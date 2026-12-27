"""Fichiers de référence de l'outil : copies du poste, vérification, téléchargement, remplacement. Ce qu'un dossier en lit, et garde, est dans lookups.py.

Config.references_dir : la copie en service de chaque fichier, sa copie précédente dans previous/, un fichier reçu et pas encore en service
dans incoming/, et state.json. La date de réception d'une copie est celle de son fichier : elle le suit quand il devient la précédente.
Seuls des fichiers entiers sont demandés : aucune requête ne porte une donnée d'un dossier.
"""

from __future__ import annotations

import csv
import hashlib
import io
import json
import logging
import os
import shutil
import threading
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path

import httpx

from . import ipinfo
from .case import _write_json_atomic, patiently
from .config import Config
from .details import Dated, date_places, dated, when
from .timeutil import parse_utc, to_iso, utcnow

# httpx y écrit l'adresse de chaque requête, et celle d'IPinfo peut porter le jeton.
logging.getLogger("httpx").setLevel(logging.WARNING)

IPINFO, VPNS, OPENASN, COUNTRIES, AGENTS = ("ipinfo_lite.parquet", "ASN-Blacklist.csv", "asn-categories.csv", "Country-Blacklist.csv",
                                            "UserAgent-Blacklist.csv")
_ANALYZER = "https://github.com/LETHAL-FORENSICS/Microsoft-Analyzer-Suite"
_LISTS = "https://raw.githubusercontent.com/LETHAL-FORENSICS/Microsoft-Analyzer-Suite/main/Blacklists/"
_OPENASN = "https://github.com/openasn/openasn"
_RELEASE = f"{_OPENASN}/releases/download/latest/"


@dataclass(frozen=True)
class Reference:
    label: str
    source: str
    page: str  # adresse montrée
    url: str  # adresse du fichier
    columns: tuple[str, ...]
    published: str | None = None  # adresse où la source publie son empreinte
    known: tuple[str, ...] = ()  # réseaux connus de tous, qui doivent y être


FILES = {
    IPINFO: Reference("Base IPinfo", "IPinfo Lite", "https://ipinfo.io/lite", f"https://ipinfo.io/data/{IPINFO}",
                      ("network", "country_code", "asn", "as_name"), f"https://ipinfo.io/data/{IPINFO}/checksums", ("8.8.8.8 AS15169", "1.1.1.1 AS13335")),
    VPNS: Reference("Liste des VPN", "Microsoft-Analyzer-Suite", _ANALYZER, _LISTS + VPNS, ("ASN", "Info", "Date")),
    OPENASN: Reference("OpenASN", "OpenASN", _OPENASN, _RELEASE + OPENASN, ("asn", "category", "openasn_flags"), f"{_RELEASE}manifest.json",
                       ("15169", "13335", "8075")),
    COUNTRIES: Reference("Liste des pays", "Microsoft-Analyzer-Suite", _ANALYZER, _LISTS + COUNTRIES, ("Country",)),
    AGENTS: Reference("Liste des user agents", "Microsoft-Analyzer-Suite", _ANALYZER, _LISTS + AGENTS, ("UserAgent", "Category")),
}
STATE, PREVIOUS, INCOMING = "state.json", "previous", "incoming"
KEY = "ipinfo"  # service de keys.py dont la clé est aussi le jeton de la base
UNREADABLE, ABSENT = "illisible", "absente"
ONCE = timedelta(hours=24)  # la base IPinfo n'est téléchargée qu'une fois par 24 heures au lancement
OLD = timedelta(days=7)
TRANSPORT: httpx.BaseTransport | None = None  # remplacé par les tests : aucun ne joint Internet


# --- Copies -----------------------------------------------------------------------------------------------------------------------

_LOCKS: dict[str, threading.RLock] = {}
_GUARD = threading.Lock()


def _lock(folder: Path) -> threading.RLock:
    with _GUARD:
        return _LOCKS.setdefault(os.path.normcase(os.path.abspath(folder)), threading.RLock())


class Missing(Exception):
    """Aucune copie d'un fichier de référence ne s'ouvre. reason : ABSENT ou UNREADABLE."""

    def __init__(self, name: str, reason: str):
        super().__init__(f"{FILES[name].label} {reason}")
        self.name, self.reason = name, reason


@dataclass(frozen=True)
class Copy:
    path: Path
    received_utc: str
    rows: int
    previous: bool


_READ: dict[str, tuple[tuple, object]] = {}  # chemin → (date, taille, identité), contenu d'une liste ou nombre de lignes de la base ; None : ne s'ouvre pas


def _stamp(path: Path) -> tuple:
    st = path.stat()
    return st.st_mtime_ns, st.st_size, st.st_ino


def _content(name: str, path: Path):
    """Lignes d'une liste, ou nombre de lignes de la base ; None si le fichier manque, est tenu par un autre programme ou ne s'ouvre pas.
    Tenu, il est redemandé la fois suivante."""
    try:
        patiently(lambda: open(path, "rb").close(), wait=0.2)  # regardé à chaque page : l'autre copie sert plutôt que d'attendre
        key, stamp = str(path), _stamp(path)
    except OSError:
        return None
    if (known := _READ.get(key)) and known[0] == stamp:
        return known[1]
    try:
        found = ipinfo.count(path, FILES[name].columns) if name == IPINFO else _rows(path, FILES[name].columns)
    except (ipinfo.UnreadableBase, UnicodeDecodeError, csv.Error, ValueError):
        found = None
    except OSError:
        return None
    _READ[key] = (stamp, found)
    return found


def _rows(path: Path, columns: tuple[str, ...]) -> list[dict]:
    """Lignes d'une liste, avec ses seules colonnes utiles ; ValueError si l'une manque, dans l'en-tête ou dans une ligne coupée."""
    reader = csv.DictReader(io.StringIO(patiently(path.read_bytes).decode("utf-8-sig"), newline=""))
    rows = [{c: row.get(c) for c in columns} for row in reader]
    if not set(columns) <= set(reader.fieldnames or []) or any(None in row.values() for row in rows):
        raise ValueError("colonne absente")
    return rows


def _received(path: Path) -> str:
    return to_iso(datetime.fromtimestamp(path.stat().st_mtime, timezone.utc))


def _copy(name: str, path: Path, previous: bool = False) -> Copy | None:
    found = _content(name, path)
    if found is None:
        return None
    try:
        return Copy(path, _received(path), found if isinstance(found, int) else len(found), previous)
    except OSError:
        return None


def _copies(folder: Path, name: str) -> Iterator[Copy]:
    """Copies qui s'ouvrent : celle en service, puis la précédente."""
    for path, previous in ((folder / name, False), (folder / PREVIOUS / name, True)):
        if found := _copy(name, path, previous):
            yield found


def _lost(folder: Path, name: str) -> str:
    return UNREADABLE if (folder / name).exists() or (folder / PREVIOUS / name).exists() else ABSENT


def problem(cfg: Config, name: str) -> str | None:
    """« illisible » ou « absente » quand aucune copie de ce fichier ne sert, sinon None."""
    prepare(cfg)
    return None if next(_copies(cfg.references_dir, name), None) else _lost(cfg.references_dir, name)


def stamps(cfg: Config) -> tuple:
    """Change dès qu'une copie change, sans en ouvrir aucune."""
    prepare(cfg)
    out = []
    for name in FILES:
        for path in (cfg.references_dir / name, cfg.references_dir / PREVIOUS / name):
            try:
                out.append(_stamp(path))
            except OSError:
                out.append(None)
    return tuple(out)


def read(cfg: Config, name: str, reader: Callable) -> tuple[object, str]:
    """(ce que reader tire du fichier, date de réception de la copie lue) ; Missing si aucune ne s'ouvre. reader reçoit les lignes d'une
    liste, ou le chemin de la base, dont des pages peuvent être abîmées sans que son en-tête le dise."""
    prepare(cfg)
    folder = cfg.references_dir
    with _lock(folder):  # jamais remplacée pendant la lecture
        for copy in _copies(folder, name):
            if name != IPINFO:
                return reader(_READ[str(copy.path)][1]), copy.received_utc
            try:
                return reader(copy.path), copy.received_utc
            except ipinfo.UnreadableBase:
                _READ[str(copy.path)] = (_stamp(copy.path), None)
    raise Missing(name, _lost(folder, name))


# --- État -------------------------------------------------------------------------------------------------------------------------

def _state(folder: Path) -> dict[str, dict]:
    """{fichier: ce qu'on sait de ses vérifications} ; vide si state.json manque ou ne se lit pas."""
    try:
        found = json.loads(patiently((folder / STATE).read_bytes))["files"]
        return {name: dict(found.get(name) or {}) for name in FILES}
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        return {name: {} for name in FILES}


def _note(folder: Path, name: str | None = None, **fields) -> None:
    """Écrit state.json, avec ces champs de plus pour ce fichier."""
    with _lock(folder):
        files = _state(folder)
        if name:
            files[name] |= fields
        for each, entry in files.items():
            copy = _copy(each, folder / each)
            entry |= {"received_utc": copy and copy.received_utc, "rows": copy and copy.rows}
            for key in ("checked_utc", "verified_utc", "downloaded_utc", "mark", "error"):
                entry.setdefault(key, None)
        _write_json_atomic(folder / STATE, {"format": 1, "files": files})


def prepare(cfg: Config) -> None:
    """Au premier lancement de cette version, les fichiers de config.toml deviennent les premières copies ; ensuite ils ne sont plus lus
   . state.json, écrit en dernier, dit que c'est fait."""
    folder = cfg.references_dir
    if (folder / STATE).exists():
        return
    try:
        _first_copies(cfg)
    except OSError:  # dossier où rien ne s'écrit : l'outil marche sans ces fichiers, et recommencera
        pass


def _first_copies(cfg: Config) -> None:
    folder = cfg.references_dir
    with _lock(folder):
        if (folder / STATE).exists():
            return
        folder.mkdir(parents=True, exist_ok=True)
        lists = {name: Path(cfg.blacklists_dir) / name for name in (VPNS, COUNTRIES, AGENTS)} if cfg.blacklists_dir else {}
        for name, path in {**({IPINFO: Path(cfg.ipinfo_parquet)} if cfg.ipinfo_parquet else {}), **lists}.items():
            if _content(name, path) is not None:
                _place(path, folder / name)
        _note(folder)


def _place(source: Path, target: Path) -> None:
    """Copie source à la place de target, d'un coup, avec sa date."""
    target.parent.mkdir(parents=True, exist_ok=True)
    tmp = target.with_name(f"{target.name}.{os.getpid()}.tmp")
    shutil.copy2(source, tmp)
    patiently(lambda: os.replace(tmp, target))


# --- Mise en service -----------------------------------------------------------------------------------------------------

HELD = "copie en service tenue par un autre programme"
_USING: dict[str, int] = {}  # dossier des copies → tâches de l'outil en cours


@contextmanager
def task(cfg: Config) -> Iterator[None]:
    """Tâche de l'outil : aucun fichier de référence ne change avant la fin de la dernière."""
    folder, key = cfg.references_dir, str(cfg.references_dir)
    with _lock(folder):
        _USING[key] = _USING.get(key, 0) + 1
    try:
        yield
    finally:
        with _lock(folder):
            _USING[key] -= 1
            try:
                install(cfg)
            except OSError:  # state.json tenu : une tâche finie ne devient pas un échec pour lui
                pass


def busy(cfg: Config) -> bool:
    return _USING.get(str(cfg.references_dir), 0) > 0


def install(cfg: Config) -> None:
    """Met en service les fichiers reçus, si aucune tâche ne tourne. Une copie tenue par un autre programme reste, et le fichier reçu attend."""
    folder = cfg.references_dir
    with _lock(folder):
        for name in FILES:
            incoming, current = folder / INCOMING / name, folder / name
            if busy(cfg) or not incoming.exists():
                continue
            try:
                if current.exists():
                    patiently(lambda: open(current, "r+b").close())  # tenue : rien n'est touché, la copie précédente non plus
                    if _content(name, current) is not None:  # abîmée, elle ne remplace pas une précédente qui s'ouvre
                        _place(current, folder / PREVIOUS / name)
                patiently(lambda: os.replace(incoming, current))
            except OSError:
                _note(folder, name, error=HELD)
                continue
            _note(folder, name, **({"error": None} if _state(folder)[name].get("error") == HELD else {}))


# --- Vérification et téléchargement ---------------------------------------------------------------------------------------

class Refused(Exception):
    """Fichier refusé, ou source qui ne répond pas comme prévu ; le message est montré à l'utilisateur."""


BAD_TOKEN = "jeton refusé par IPinfo"
UNREACHABLE = "site injoignable"
WEB_PAGE = "page web reçue à la place du fichier"
FINGERPRINT = "fichier incomplet ou modifié en route : son empreinte n'est pas celle que la source publie"
SPOILED = "fichier reçu illisible, ou une colonne attendue y manque"
SHRUNK = "fichier reçu de moins de la moitié des lignes de la copie en service"
UNKNOWN = "des réseaux connus de tous manquent dans le fichier reçu"


def _digest(path: Path) -> str:
    with open(path, "rb") as fh:
        return hashlib.file_digest(fh, "sha256").hexdigest()


def _answered(resp: httpx.Response) -> httpx.Response:
    if resp.status_code == 429:
        raise Refused("limite de téléchargements du site atteinte")
    if resp.status_code >= 400:
        raise Refused(f"le site a répondu par une erreur ({resp.status_code})")
    return resp


def _published(name: str, resp: httpx.Response) -> str:
    """Empreinte SHA-256 que la source publie."""
    try:
        data = resp.json()
        found = next(f["sha256"] for f in data["files"] if f["name"] == name) if name == OPENASN else data.get("checksums", data)["sha256"]
        return found.lower()
    except (ValueError, KeyError, TypeError, AttributeError, StopIteration):
        raise Refused("la source n'a pas donné l'empreinte de son fichier") from None


def _refusal(folder: Path, name: str, path: Path, published: str | None) -> str | None:
    """Pourquoi un fichier reçu ne peut pas servir, sinon None."""
    with open(path, "rb") as fh:
        head = fh.read(512).lstrip(b"\xef\xbb\xbf \t\r\n").lower()
    if head.startswith((b"<!doctype", b"<html", b"<?xml")):
        return WEB_PAGE
    if published and _digest(path) != published:
        return FINGERPRINT
    copy, now = _copy(name, path), next(_copies(folder, name), None)
    _, found = _READ.pop(str(path), (None, None))  # sous un nom provisoire : inutile en mémoire ensuite
    if copy is None or not copy.rows:
        return SPOILED
    if now and copy.rows * 2 < now.rows:
        return SHRUNK
    known = FILES[name].known
    if name == IPINFO:
        seen = ipinfo.lookup([k.split()[0] for k in known], path)
        lost = any((seen.get(ip) or {}).get("asn") != asn for ip, asn in (k.split() for k in known))
    else:
        lost = bool(known) and not set(known) <= {row["asn"] for row in found}
    return UNKNOWN if lost else None


class Updater:
    """Vérifications et téléchargements en arrière-plan, un fichier par fil : aucun n'attend ni n'empêche les autres."""

    def __init__(self, cfg: Config, keys: Callable[[], dict[str, str]], transport: httpx.BaseTransport | None = None, now: Callable[[], datetime] = utcnow):
        self.cfg, self.keys, self.transport, self.now = cfg, keys, transport, now
        self._running: dict[str, bool] = {}  # fichier en cours → à refaire ensuite, un jeton ayant changé
        self._guard = threading.Lock()

    @property
    def running(self) -> set[str]:
        return set(self._running)

    def launch(self) -> None:
        """Au lancement de l'interface : fichiers reçus mis en service, puis toutes les sources vérifiées."""
        prepare(self.cfg)
        install(self.cfg)
        self.start()

    def start(self, forced: bool = False, names: tuple[str, ...] = tuple(FILES), again: bool = False) -> None:
        """forced : « Mettre à jour maintenant ». again : refaire à la suite ce qui est déjà en cours. Un fichier en cours ne repart pas."""
        prepare(self.cfg)
        with self._guard:
            for name in names:
                if name in self._running:
                    self._running[name] |= again
                    continue
                self._running[name] = False
                threading.Thread(target=self._work, args=(name, forced), daemon=True).start()

    def _work(self, name: str, forced: bool) -> None:
        while True:
            try:
                self._update(name, forced)
            except Exception:  # state.json impossible à écrire : l'état d'avant reste affiché
                pass
            with self._guard:
                if not self._running[name]:
                    del self._running[name]
                    return
                self._running[name], forced = False, True

    def _update(self, name: str, forced: bool) -> None:
        folder, token = self.cfg.references_dir, None
        if name == IPINFO and not (token := self.keys().get(KEY)):
            return  # rien n'est demandé : la page dit d'enregistrer un jeton
        try:
            with httpx.Client(transport=self.transport or TRANSPORT, timeout=30.0, follow_redirects=True) as client:
                self._check(client, name, token, forced)
            said = {"error": None, "verified_utc": to_iso(self.now())}
        except Refused as exc:
            said = {"error": str(exc)}
        except httpx.HTTPError:
            said = {"error": UNREACHABLE}
        except OSError:
            said = {"error": "écriture impossible sur ce poste"}
        except Exception:
            said = {"error": "erreur imprévue"}
        _note(folder, name, **{"checked_utc": to_iso(self.now()), **said})
        install(self.cfg)

    @contextmanager
    def _get(self, client: httpx.Client, url: str, token: str | None, headers: dict | None = None) -> Iterator[httpx.Response]:
        """Réponse à lire. Le jeton est dans un en-tête, que httpx ne suit pas vers un autre site ; refusé ainsi, un seul essai dans
        l'adresse, seule forme que documente IPinfo pour un fichier."""
        if token is None:
            with client.stream("GET", url, headers=headers) as resp:
                yield _answered(resp)
            return
        with client.stream("GET", url, headers={"Authorization": f"Bearer {token}"}) as resp:
            if resp.status_code not in (401, 403):
                yield _answered(resp)
                return
        with client.stream("GET", url, params={"token": token}) as resp:
            if resp.status_code in (401, 403):
                raise Refused(BAD_TOKEN)
            yield _answered(resp)

    def _check(self, client: httpx.Client, name: str, token: str | None, forced: bool) -> None:
        folder, ref = self.cfg.references_dir, FILES[name]
        entry, published, headers = _state(folder)[name], None, None
        waiting = folder / INCOMING / name
        held = waiting if waiting.exists() else folder / name if _content(name, folder / name) is not None else None
        if ref.published:
            with self._get(client, ref.published, token) as resp:
                resp.read()
                published = _published(name, resp)
            if held and (entry.get("mark") or _digest(held)) == published:
                return
            if name == IPINFO and not forced and held and (last := entry.get("downloaded_utc")) and self.now() - parse_utc(last) < ONCE:
                return
        elif held and entry.get("mark"):
            headers = {"If-None-Match": entry["mark"]}
        waiting.parent.mkdir(parents=True, exist_ok=True)
        part = waiting.with_name(f"{name}.part")
        with self._get(client, ref.url, token, headers) as resp:
            if resp.status_code == 304:
                return
            if "text/html" in resp.headers.get("Content-Type", ""):
                raise Refused(WEB_PAGE)
            with open(part, "wb") as fh:
                for chunk in resp.iter_bytes():
                    fh.write(chunk)
            mark = published or resp.headers.get("ETag")
        now = self.now()
        _note(folder, name, downloaded_utc=to_iso(now))
        os.utime(part, (now.timestamp(), now.timestamp()))
        if why := _refusal(folder, name, part, published):
            part.unlink(missing_ok=True)
            raise Refused(why)
        with _lock(folder):
            os.replace(part, waiting)
            _note(folder, name, mark=mark)


# --- Page « Données de référence » et bandeau de l'accueil -----------------------------------------------------------------

def day(utc: str) -> str:
    return f"{parse_utc(utc):%d/%m/%Y}"


NO_TOKEN = "enregistrer un jeton IPinfo"
WAITING = "reçue, en service à la fin de la tâche en cours"


def _said(cfg: Config, name: str, entry: dict, copy: Copy | None, token: bool) -> tuple[str, Dated]:
    """(« ok », « new », « wait » ou « bad », état d'un fichier)."""
    lost = None if copy else "absente" if _lost(cfg.references_dir, name) == ABSENT else "illisible"
    if (cfg.references_dir / INCOMING / name).exists() and busy(cfg):
        return "wait", dated(WAITING)
    if name == IPINFO and not token:
        since = f"pas mise à jour depuis le {day(entry['verified_utc'])}" if entry.get("verified_utc") else "jamais mise à jour"
        text = dated(f"{lost or since} : {NO_TOKEN}")
    elif entry.get("error"):
        text = dated("échec le ", when(entry["checked_utc"] or ""), f" : {entry['error']}.", *([f" Copie du {day(copy.received_utc)} utilisée."] if copy else []))
        text = dated(f"{lost}, ", text) if lost else text
    elif lost:
        text = dated(lost)
    elif copy.previous:
        text = dated(f"copie en service illisible. Copie précédente, du {day(copy.received_utc)}, utilisée.")
    elif entry.get("verified_utc"):
        return "ok", dated("à jour")
    else:
        return "new", dated("pas encore vérifiée")
    if copy and copy.previous and "précédente" not in text:
        text = dated(text, " C'est la copie précédente : celle en service ne s'ouvre pas.")
    return "bad", text


def view(cfg: Config, running: set[str], token: bool) -> list[dict]:
    """Une ligne par fichier de référence. Aucune phrase ne porte un chemin du poste, ni le jeton."""
    prepare(cfg)
    states, out = _state(cfg.references_dir), []
    for name, ref in FILES.items():
        copy = next(_copies(cfg.references_dir, name), None)
        level, text = _said(cfg, name, states[name], copy, token)
        out.append({"file": name, "label": ref.label, "source": ref.source, "page": ref.page, "received_utc": copy and copy.received_utc, "rows": copy and copy.rows,
                    "verified_utc": states[name].get("verified_utc"), "level": level, "text": text, "dates": date_places(text), "updating": name in running})
    return out


def alert(cfg: Config, running: set[str], token: bool, now: datetime) -> str | None:
    """Bandeau de l'accueil : fichiers absents, ou pas vérifiés avec succès depuis plus de 7 jours. Jamais vérifié, un fichier compte depuis
    sa réception."""
    late = []
    for row in view(cfg, running, token):
        since = row["verified_utc"] or row["received_utc"]
        if row["updating"] or row["received_utc"] and now - parse_utc(since) <= OLD:
            continue
        said = f"copie du {day(row['received_utc'])}" if row["received_utc"] else "aucune copie"
        late.append(f"{row['label']} ({said}{f', {NO_TOKEN}' if row['file'] == IPINFO and not token else ''})")
    return f"Données de référence non vérifiées depuis plus de 7 jours, ou absentes : {', '.join(late)}." if late else None
