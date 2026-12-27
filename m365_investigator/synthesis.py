"""Synthèse des connexions de 2 Sessions : quatre tableaux et des exclusions.

Tout est calculé à la lecture, à partir des connexions de la base ; seules les exclusions sont enregistrées
(db.exclusions). Une exclusion ne vaut que pour ces tableaux et pour la liste des sessions affichées : tables.get_rows
ne l'applique pas à « sessions », que lisent aussi les étapes, les plages et la Timeline.

Une ligne porte, en plus de ses colonnes : item_key, sa clé stable d'un calcul à l'autre ; session_keys, les sessions
qu'elle montre ; exclude, {colonne: [champ, valeur]} de chaque valeur qui peut s'exclure ; refs, les enregistrements
qu'elle regroupe.
"""

from __future__ import annotations

import ipaddress
import json
from collections import Counter
from collections.abc import Callable, Iterable
from dataclasses import dataclass

from . import account, countries, db, lookups
from .case import Case
from .readings import read_utc
from .timeutil import parse_utc
from .collect import DATA_STATUSES
from .details import join
from .raw_records import noting_unreadable

NA = "non disponible"
PROVENANCE, COUNTRIES, NETWORKS, DEVICES = ("synthesis_provenance", "synthesis_countries", "synthesis_networks",
                                            "synthesis_devices")
# Tableaux, dans l'ordre des onglets.
TABLES = {PROVENANCE: "Provenance", COUNTRIES: "Plusieurs pays", NETWORKS: "Réseaux", DEVICES: "Machines"}
SECTIONS = {"provenance": PROVENANCE, "pays": COUNTRIES, "reseaux": NETWORKS, "machines": DEVICES}  # CLI
COLUMNS = {
    PROVENANCE: ["country_code", "organization", "os", "user_agent", "succeeded", "failed"],
    COUNTRIES: ["first_ts_utc", "session_key", "flags", "country_code", "user_agent", "succeeded", "failed", "note"],
    NETWORKS: ["country_code", "connection_type", "organization", "network", "top_ip", "succeeded", "failed"],
    # user_agent et ips : une valeur par ligne de texte ; user_agent garde ce nom, où aucune IP n'est cherchée
    # (anonymize.AGENT_COLUMNS).
    DEVICES: ["device_name", "registered_utc", "os", "trust_type", "user_agent", "country_code", "ips", "succeeded",
              "failed", "note"],
}

NOT_REGISTERED = "non enregistrée sur le compte"
REGISTRATION_UNKNOWN = "enregistrement non disponible"
NEVER_SEEN = "aucune connexion vue"
ALL_EXCLUDED = "toutes ses connexions sont exclues"
SIGNINS_UNKNOWN = "connexions non disponibles"


# --- Valeurs d'une connexion -----------------------------------------------------------------------------------------------
# « » : valeur absente, qui se regroupe et s'exclut comme une valeur.

def _country(s: dict) -> str:
    return s["country_code"] or db.tie_display(s.get("country_tie")) or ""


def _asn(s: dict) -> str:
    return s["asn"] or db.tie_display(s.get("asn_tie")) or ""


def _organization(s: dict) -> str | None:
    """Toujours suivie de son ASN : sans lui, des réseaux différents tomberaient dans une même ligne « non disponible ». Une IP que la base
    IPinfo n'a pas pu dire n'en a pas : la raison à sa place."""
    asn = _asn(s)
    if not asn and (s["as_name"] or "").startswith(lookups.NOT_READ):
        return s["as_name"]
    return f"{s['as_name'] or NA} ({asn})" if asn else None


def _type(s: dict) -> str:
    return {True: "interactive", False: "non interactive"}.get(s["interactive"], "")


def _network(s: dict) -> str:
    """Réseau à taille fixe : /24 en IPv4, /48 en IPv6."""
    try:
        ip = ipaddress.ip_address(s["ip"] or "")
    except ValueError:
        return ""
    return ipaddress.ip_network(f"{ip}/{24 if ip.version == 4 else 48}", strict=False).with_prefixlen


def _device(s: dict) -> str:
    return (s.get("device_id") or "").lower()


@dataclass(frozen=True)
class Field:
    label: str
    of: Callable[[dict], str]


# Champs qui s'excluent : une organisation par son ASN, une machine par l'identifiant de l'appareil.
FIELDS = {
    "country": Field("Pays", _country), "asn": Field("Organisation", _asn), "os": Field("OS", lambda s: s["os"] or ""),
    "user_agent": Field("User agent", lambda s: s["user_agent"] or ""), "interactive": Field("Type de connexion", _type),
    "network": Field("Réseau", _network), "ip": Field("IP", lambda s: s["ip"] or ""), "device": Field("Machine", _device),
}


# --- Lignes ------------------------------------------------------------------------------------------------------------------

def _counts(signins: list[dict]) -> dict:
    """Une connexion au résultat inconnu compte parmi les échouées : la somme des deux colonnes reste le nombre de
    connexions."""
    ok = sum(1 for s in signins if s["success"] is True)
    return {"succeeded": ok, "failed": len(signins) - ok}


def _order(row: dict) -> tuple[int, int]:
    return -row["succeeded"], -row["failed"]


def _grouped(signins: list[dict], *keys: Callable[[dict], object]) -> dict[tuple, list[dict]]:
    """Connexions par combinaison de valeurs, dans l'ordre où elles apparaissent."""
    out: dict[tuple, list[dict]] = {}
    for s in signins:
        out.setdefault(tuple(k(s) for k in keys), []).append(s)
    return out


def _row(key: Iterable, signins: list[dict], exclude: dict, **values) -> dict:
    return {**values, **_counts(signins), "item_key": json.dumps(list(key), ensure_ascii=False),
            "session_keys": sorted({s["session_key"] for s in signins}), "exclude": exclude,
            "refs": [s["raw_ref"] for s in signins]}


def _counted(value: str, n: int) -> str:
    return f"{value or NA} ({n})"


def _top(values: Iterable[str]) -> list[tuple[str, int]]:
    """Valeurs de la plus fréquente à la moins fréquente ; à égalité, la première apparue."""
    return sorted(Counter(values).items(), key=lambda item: -item[1])


def _provenance(signins: list[dict]) -> list[dict]:
    rows = []
    for (country, org, os_, agent), found in _grouped(signins, _country, _organization, FIELDS["os"].of, FIELDS["user_agent"].of).items():
        rows.append(_row((country, org, os_, agent), found, {
            "country_code": ["country", country], "organization": ["asn", _asn(found[0])], "os": ["os", os_],
            "user_agent": ["user_agent", agent]},
            country_code=country or None, organization=org, os=os_ or None, user_agent=agent or None))
    return sorted(rows, key=_order)


def _several_countries(everything: list[dict], kept: set[int], sessions: dict[str, dict], labels: dict[str, str]) -> list[dict]:
    """Critère et mention calculés sur toutes les connexions de la session, exclues comprises : après les exclusions, le
    changement de pays d'un jeton rejoué disparaîtrait."""
    blocks = []
    for (key,), signins in _grouped(everything, lambda s: s["session_key"]).items():
        known = {s["country_code"] for s in signins if s["country_code"]}  # ni absence, ni égalité de géolocalisation
        if len(known) < 2 and len({s["user_agent"] for s in signins if s["user_agent"]}) < 2:
            continue
        left = [s for s in signins if id(s) in kept]
        gone = len(known - {s["country_code"] for s in left})
        note = f"{len(known)} pays dans la session, dont {gone} exclu{'s' if gone > 1 else ''}" if gone else None
        session = sessions.get(key) or {}
        flags = [labels.get(f, f) for f in session.get("flags") or []]  # une étiquette à détail reste entière (detections.shown)
        rows = [_row((key, country, agent), found, {"country_code": ["country", country], "user_agent": ["user_agent", agent]},
                     first_ts_utc=session.get("first_ts_utc"), session_key=key, flags=flags, country_code=country or None,
                     user_agent=agent or None, note=note)
                for (country, agent), found in _grouped(left, _country, FIELDS["user_agent"].of).items()]
        blocks.append((not flags, _order(_counts(left)), sorted(rows, key=_order)))
    return [r for _, _, rows in sorted(blocks, key=lambda b: b[:2]) for r in rows]


def _networks(signins: list[dict], values: lookups.Values) -> list[dict]:
    """network_note : type et VPN du réseau, sous l'organisation."""
    rows = []
    for (country, kind, org, network), found in _grouped(signins, _country, _type, _organization, _network).items():
        [(ip, n), *_] = _top(FIELDS["ip"].of(s) for s in found)
        rows.append(_row((country, kind, org, network), found, {
            "country_code": ["country", country], "connection_type": ["interactive", kind], "organization": ["asn", _asn(found[0])],
            "network": ["network", network], "top_ip": ["ip", ip]},
            country_code=country or None, connection_type=kind or None, organization=org, network_note=values.note(_asn(found[0])),
            network=_counted(network, len(found)), top_ip=_counted(ip, n)))
    return sorted(rows, key=_order)


@dataclass
class Devices:
    """Appareils de toutes les listes collectées ; complete : toutes se lisent, et la dernière a été lue après la fin de la
    période des connexions affichées. Un appareil ajouté entre les deux serait dit absent du compte."""
    sheets: list[dict]
    complete: bool


def _collected_devices(case: Case) -> Devices:
    with noting_unreadable() as lost:
        items = account.state_items(case, "account_devices")
    entry = case.shown_sources().get("account_devices")
    period = case.collected_period()
    read = read_utc(entry)
    late = bool(read and period and parse_utc(read) < parse_utc(period["to_utc"]))
    sheets, seen = [], set()
    for item in items:  # la photo la plus récente d'abord : deux fiches d'un même appareil n'en font qu'une
        ident = (item["record"].get("deviceId") or "").lower()
        if ident and ident in seen:
            continue
        seen.add(ident)
        sheets.append({**item, "device_id": ident})
    return Devices(sheets, not lost and entry is not None and entry["status"] in DATA_STATUSES and not late)


def _lines(values: Iterable[str]) -> str | None:
    return "\n".join(v or NA for v, _ in _top(values)) or None


def _devices(everything: list[dict], kept: set[int], devices: Devices) -> list[dict]:
    by_device = {k: found for (k,), found in _grouped(everything, _device).items() if k}
    unread = any(s.get("device_id") is None for s in everything)  # identifiant jamais gardé : une absence ne prouve rien

    def row(ident: str, key: str, sheet: dict | None) -> dict:
        found = by_device.get(ident, [])
        left = [s for s in found if id(s) in kept]
        record = (sheet or {}).get("record") or {}
        name = record.get("displayName") or next((v for v, _ in _top(s["device_name"] for s in found if s["device_name"])), None)
        systems = [v for v, _ in _top(s["os"] for s in found if s["os"])]
        os_ = record.get("operatingSystem") or (", ".join(systems) if not sheet else None)
        exclude = {"device_name": ["device", ident]} if found else {}
        # Le système de la fiche (« Windows ») n'est pas toujours celui des connexions (« Windows 10 ») : le « ⊘ » n'y est
        # que s'il exclurait quelque chose.
        if left and systems == [os_]:
            exclude["os"] = ["os", os_]
        for column, name_ in (("user_agent", "user_agent"), ("country_code", "country"), ("ips", "ip")):
            values = {FIELDS[name_].of(s) for s in left}
            if len(values) == 1:
                exclude[column] = [name_, values.pop()]
        gone = sheet["photo"] if sheet and sheet["photo"].startswith(("absent depuis", "vu le")) else None
        notes = [gone if sheet else NOT_REGISTERED if devices.complete else REGISTRATION_UNKNOWN,
                 ALL_EXCLUDED if found and not left else None if found else SIGNINS_UNKNOWN if unread or not ident else NEVER_SEEN]
        return _row((key,), left, exclude, device_name=name, registered_utc=(sheet or {}).get("ts_utc"), os=os_,
                    trust_type=record.get("trustType"), user_agent=_lines(FIELDS["user_agent"].of(s) for s in left),
                    country_code=", ".join(v or NA for v, _ in _top(_country(s) for s in left)) or None,
                    ips=_lines(FIELDS["ip"].of(s) for s in left), note=join(" ; ", notes) or None)

    rows = [row(d["device_id"], d["device_id"] or d["item_key"], d) for d in devices.sheets]
    known = {d["device_id"] for d in devices.sheets}
    rows += [row(ident, ident, None) for ident in by_device if ident not in known]
    return sorted(rows, key=_order)


# --- Vue -----------------------------------------------------------------------------------------------------------------------

@dataclass
class Exclusion:
    field: str
    value: str
    created_utc: str
    shown: str  # valeur affichée

    @property
    def label(self) -> str:
        return f"{FIELDS[self.field].label} = {self.shown}"


class Synthesis:
    """Tableaux, exclusions et sessions d'un dossier, calculés une fois."""

    def __init__(self, case: Case, exclusions: bool = True):
        """exclusions : faux, les tableaux se calculent comme si aucune n'était posée."""
        self.case = case
        self.signins = db.signins_of(case)
        self.sessions = {s["session_key"]: s for s in db.sessions(case)}
        self._sheets: Devices | None = None
        self.exclusions = [Exclusion(e["field"], e["value"], e["created_utc"], self._shown(e["field"], e["value"]))
                           for e in (db.exclusions(case) if exclusions else []) if e["field"] in FIELDS]
        by_field: dict[str, set[str]] = {}
        for e in self.exclusions:
            by_field.setdefault(e.field, set()).add(e.value)
        self.left = [s for s in self.signins if not any(FIELDS[f].of(s) in values for f, values in by_field.items())]
        self.kept = {id(s) for s in self.left}

    @property
    def devices(self) -> Devices:
        if self._sheets is None:
            self._sheets = _collected_devices(self.case)
        return self._sheets

    def _shown(self, field: str, value: str) -> str:
        """Valeur telle que les tableaux l'écrivent ; le nom d'une organisation ou d'une machine est retrouvé dans le dossier."""
        if field == "country":
            return countries.display(value) or NA
        if field == "asn" and value:
            names = _top(s["as_name"] for s in self.signins if s["as_name"] and _asn(s) == value)
            return f"{names[0][0] if names else NA} ({value})"
        if field == "device":
            names = [d["record"].get("displayName") for d in self.devices.sheets if d["device_id"] == value]
            names += [v for v, _ in _top(s["device_name"] for s in self.signins if _device(s) == value and s["device_name"])]
            return next(filter(None, names), value)
        return value or NA

    def rows(self, table: str) -> list[dict]:
        if table == PROVENANCE:
            return _provenance(self.left)
        if table == NETWORKS:
            return _networks(self.left, lookups.kept(self.case))
        if table == COUNTRIES:
            labels = {r["rule_id"]: r["label"] for r in db.query(self.case, "SELECT rule_id, label FROM detection_runs")}
            return _several_countries(self.signins, self.kept, self.sessions, labels)
        return _devices(self.signins, self.kept, self.devices)

    @property
    def excluded(self) -> list[str]:
        """Sessions dont toutes les connexions sont exclues, dans l'ordre de la liste."""
        if not self.exclusions:
            return []
        seen = {s["session_key"] for s in self.left}
        return [k for k in self.sessions if k not in seen]

    @property
    def masked(self) -> list[dict]:
        """Sessions masquées : celles-là, sauf les malveillantes."""
        return [self.sessions[k] for k in self.excluded if self.sessions[k]["malicious"] is not True]

    def unread_files(self) -> set[str]:
        """Pages de connexions dont l'identifiant d'appareil n'a pas été gardé."""
        return {(s["raw_ref"] or "").partition("#")[0] for s in self.signins if s.get("device_id") is None}


def view(case: Case) -> dict:
    """Tableaux avec les sessions de chaque ligne, exclusions et sessions entièrement exclues, pour le navigateur."""
    s = Synthesis(case)
    return {"n_signins": len(s.signins), "excluded": s.excluded,
            "exclusions": [{"field": e.field, "value": e.value, "label": e.label, "created_utc": e.created_utc} for e in s.exclusions],
            "tables": {t: {"rows": s.rows(t), "notice": devices_notice(case, s) if t == DEVICES else None} for t in TABLES}}


def written(rows: list[dict]) -> list[dict]:
    """Lignes d'un export ou d'une copie : le type du réseau et ses VPN dans la case de l'organisation, comme à l'écran."""
    return [{**r, "organization": f"{r['organization']}\n{r['network_note']}"} if r.get("network_note") else r for r in rows]


def devices_notice(case: Case, s: Synthesis) -> str | None:
    """Pourquoi des connexions n'ont pas leur identifiant d'appareil, sinon None."""
    from . import integrity  # integrity importe des modules qui lisent celui-ci

    files = s.unread_files()
    if not files:
        return None
    if cause := integrity.upgrade_blocked(case):
        return ("Des connexions n'ont pas leur identifiant d'appareil : la base de ce dossier vient d'une version précédente "
                f"de l'outil, et n'a pas pu être mise à jour : {cause}. Elle le sera à l'ouverture du dossier, une fois la "
                "cause levée.")
    lost = integrity.sources(case)
    names = ", ".join(f"{rel} ({lost[rel]['reason']})" if rel in lost else rel for rel in sorted(files))
    return f"Des connexions n'ont pas leur identifiant d'appareil : la base les garde d'un fichier illisible, {names}."


# --- Ce que disent les exports, les copies et la CLI -------------------------------------------------------------

def masked_text(masked: list[dict]) -> str:
    n, flagged = len(masked), sum(1 for m in masked if m["flags"])
    return (f"{n} {'sessions masquées' if n > 1 else 'session masquée'} par les exclusions"
            + (f", dont {flagged} avec une anomalie" if flagged else ""))


def exclusion_lines(case: Case, table: str, where: str, shown: Iterable[str] = (), masked_only: bool = False,
                    mask: Callable[[Exclusion], str] | None = None) -> list[str]:
    """Exclusions du dossier et ce qu'elles retirent de ce fichier, de cette copie ou de cette liste ; rien sans exclusion.
    where : « ce fichier »… ; shown : sessions écrites ; mask : valeur affichée d'une exclusion dans une copie pour LLM."""
    s = Synthesis(case)
    if not s.exclusions:
        return []
    said = " ; ".join(f"{FIELDS[e.field].label} = {mask(e) if mask else e.shown}" for e in s.exclusions)
    text = f"Exclusions de 2 Sessions : {said}."
    here = f"{where[0].upper()}{where[1:]}"
    if table in TABLES:
        return [f"{text} Leurs connexions ne sont pas comptées ici."]
    if masked_only:
        return [f"{text} {here} ne contient que des sessions masquées par les exclusions."]
    written = set(shown)
    masked = [m for m in s.masked if m["session_key"] not in written]
    if not masked:
        return [text]
    return [f"{text} {masked_text(masked)} : {'elles ne sont' if len(masked) > 1 else 'elle n' + chr(39) + 'est'} pas dans {where}."]


def masker(ps) -> Callable[[Exclusion], str]:
    """Valeur d'une exclusion masquée comme dans les lignes des tableaux."""
    def mask(e: Exclusion) -> str:
        if e.shown == NA:
            return NA
        if e.field == "device":
            return ps.value("host", e.shown)
        if e.field == "country":  # un client nommé « France » ne masque pas le pays
            return e.shown
        return ps.text(e.shown, hosts=e.field != "user_agent", ips=e.field != "user_agent", device_lines=False)
    return mask
