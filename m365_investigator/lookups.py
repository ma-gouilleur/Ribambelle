"""Ce qu'un dossier a lu des fichiers de référence, et garde pour toujours.

enrichment/networks.json : {"format", "ips", "asns", "countries", "user_agents"}, chaque valeur avec la date de réception du fichier qui l'a
donnée. Une valeur gardée n'est jamais relue. Une valeur qu'aucune copie n'a pu donner n'y est pas : c'est ce qui la fait relire quand le
fichier redevient lisible. Les pages lisent ce fichier, jamais les copies : elles auraient l'opérateur du jour de leur ouverture.
"""

from __future__ import annotations

from collections.abc import Iterable
from datetime import date

from . import ipinfo, references
from .case import NETWORKS_FILE as FILE
from .case import Case, ToolFileError, load_tool_json
from .config import Config
from .normalize import ual_record
from .raw_records import tolerant_records
from .references import AGENTS, COUNTRIES, IPINFO, OPENASN, VPNS, day

# Étiquettes que donnent ces fichiers, avec leur détail après « : » (detections.shown).
VPN, REPORTED, HOSTING, COUNTRY, AGENT = ("vpn_network", "reported_network", "hosting_network", "blacklisted_country", "blacklisted_user_agent")
# Règle de chaque étiquette, et les fichiers sans lesquels elle n'est pas évaluée. La liste des VPN passe avant « Hébergeur ».
NEEDS = {VPN: (IPINFO, VPNS, OPENASN), HOSTING: (IPINFO, VPNS, OPENASN), COUNTRY: (COUNTRIES,), AGENT: (AGENTS,)}
NOT_READ = "non lu : base IPinfo "  # suivi de references.UNREADABLE ou ABSENT ; écrit à la place d'un opérateur
MICROSOFT, RENATER = "AS8075", "AS2200"
# Sources dont des pages montrent les IP, et que la base du dossier n'a pas.
OUTSIDE = ("entry_ual", "shared_ual", "ual_persistence", "ual_tenant")
_PARTS = ("ips", "asns", "countries", "user_agents")


class Values:
    """Valeurs gardées par un dossier ; gaps : {fichier: raison} de ce qui n'a pas pu être lu dans cet objet."""

    def __init__(self, data: dict | None):
        data = data or {}
        self.data = {"format": 1, **{part: dict(data.get(part) or {}) for part in _PARTS}}
        self.gaps: dict[str, str] = {}

    def ip(self, ip: str | None) -> dict | None:
        """Pays, ASN et opérateur gardés ; None pour une IP jamais lue."""
        return self.data["ips"].get(ipinfo.normalize_ip(ip) or "")

    def asn(self, asn: str | None) -> dict:
        return self.data["asns"].get(asn or "") or {}

    def operator(self, asn: str | None) -> str | None:
        return self.asn(asn).get("as_name")

    # --- Lecture des valeurs nouvelles ---
    def _from(self, cfg: Config, name: str, reader):
        try:
            return references.read(cfg, name, reader)
        except references.Missing as exc:
            self.gaps[name] = exc.reason
            return None, None

    def learn(self, cfg: Config, ips: Iterable[str | None] = (), asns: Iterable[str | None] = (), countries: Iterable[str | None] = (),
              agents: Iterable[str | None] = ()) -> None:
        """Lit dans les copies en service ce que le dossier n'a pas encore, avec les ASN de ces IP."""
        wanted = {ip for v in ips if (ip := ipinfo.normalize_ip(v))}
        if new := sorted(wanted - self.data["ips"].keys()):
            found, received = self._from(cfg, IPINFO, lambda path: ipinfo.lookup(new, path))
            if received:
                nothing = {"country_code": None, "asn": None, "as_name": None}
                self.data["ips"] |= {ip: {**(found.get(ip) or nothing), "date": received} for ip in new}
        self._asns(cfg, {a for a in asns if a} | {self.data["ips"][ip]["asn"] for ip in wanted & self.data["ips"].keys() if self.data["ips"][ip]["asn"]})
        if new := sorted({c.upper() for c in countries if c} - self.data["countries"].keys()):
            listed, received = self._from(cfg, COUNTRIES, lambda rows: {r["Country"].strip().upper() for r in rows})
            if received:
                self.data["countries"] |= {c: {"listed": c in listed, "date": received} for c in new}
        if new := sorted({a for a in agents if a} - self.data["user_agents"].keys()):
            rows, received = self._from(cfg, AGENTS, lambda rows: [(r["UserAgent"].strip(), r["Category"].strip()) for r in rows if r["UserAgent"].strip()])
            if received:
                self.data["user_agents"] |= {a: {"matches": [{"entry": e, "category": c} for e, c in _distinct(rows) if e.lower() in a.lower()], "date": received}
                                             for a in new}

    def _asns(self, cfg: Config, wanted: set[str]) -> None:
        known = self.data["asns"]

        def new(name: str) -> list[str]:
            return sorted(a for a in wanted if name not in (known.get(a) or {}).get("dates", {}))

        def keep(name: str, received: str | None, asked: list[str], values) -> None:
            for asn in asked if received else ():
                entry = known.setdefault(asn, {"dates": {}})
                known[asn] = {**entry, **values(asn), "dates": {**entry["dates"], name: received}}
        if asked := new(IPINFO):
            names, received = self._from(cfg, IPINFO, lambda path: ipinfo.operators(asked, path))
            keep(IPINFO, received, asked, lambda a: {"as_name": names.get(a)})
        if asked := new(VPNS):
            vpns, received = self._from(cfg, VPNS, lambda rows: _vpns(rows, set(asked)))
            keep(VPNS, received, asked, lambda a: dict(zip(("vpn", "vpn_added"), vpns.get(a) or ([], None))))
        if asked := new(OPENASN):
            kinds, received = self._from(cfg, OPENASN, lambda rows: {f"AS{r['asn']}": r for r in rows if f"AS{r['asn']}" in set(asked)})
            keep(OPENASN, received, asked, lambda a: {"category": (kinds.get(a) or {}).get("category") or None,
                                                      "flags": [f for f in ((kinds.get(a) or {}).get("openasn_flags") or "").split("|") if f]})

    # --- Classement d'un réseau ---
    def _neutral(self, asn: str) -> bool:
        return asn in (MICROSOFT, RENATER) or (self.operator(asn) or "").startswith("Microsoft ") or "enterprise_gw" in (self.asn(asn).get("flags") or ())

    def label(self, asns: Iterable[str | None]) -> tuple[str, list[str]] | None:
        """(étiquette, noms) d'une connexion dont voici les réseaux, celui d'Entra et celui d'IPinfo ; None sans étiquette."""
        nets = [(a, self.asn(a)) for a in dict.fromkeys(asns) if a and not self._neutral(a)]
        listed = [e["vpn"] for _, e in nets if e.get("vpn")]
        if named := [names for names in listed if any("vpn" in n.lower() for n in names)]:
            return VPN, _distinct(n for names in named for n in names)
        if listed:
            return REPORTED, _distinct(n for names in listed for n in names)
        if any("vpn_provider" in (e.get("flags") or ()) for _, e in nets):
            return VPN, []
        return (HOSTING, []) if any(e.get("category") == "hosting" for _, e in nets) else None

    def kind(self, asn: str | None) -> str | None:
        """Type d'un réseau ; « non classé » quand OpenASN ne le donne pas, None sans réseau ou si OpenASN n'a pas été lu."""
        entry = self.asn(asn)
        if asn == RENATER:
            return KINDS["education_research"]
        if asn and (asn == MICROSOFT or (entry.get("as_name") or "").startswith("Microsoft ")):
            return "Microsoft / Azure"
        if OPENASN not in entry.get("dates", {}):
            return None
        return next((KINDS[k] for k in (*(entry.get("flags") or ()), entry.get("category")) if k in KINDS), UNCLASSED)

    def note(self, asn: str | None) -> str | None:
        """Type et VPN d'un réseau, sous son organisation dans l'onglet « Réseaux »."""
        return " ; ".join(filter(None, (self.kind(asn), f"VPN connus : {', '.join(names)}" if (names := self.asn(asn).get("vpn")) else None))) or None


def _distinct(values: Iterable) -> list:
    return list(dict.fromkeys(values))


UNCLASSED = "non classé"
# Ce que dit OpenASN d'un réseau : ses marques d'abord, plus précises que sa catégorie.
KINDS = {"enterprise_gw": "Passerelle d'entreprise", "cdn": "Réseau de diffusion (CDN)", "mobile_carrier": "Opérateur mobile", "isp": "Fournisseur d'accès",
         "business": "Entreprise", "education_research": "Enseignement et recherche", "government_admin": "Administration", "hosting": "Hébergeur"}


def _vpns(rows: list[dict], wanted: set[str]) -> dict[str, tuple[list[str], str | None]]:
    """{ASN: (noms, date d'ajout)} ; un réseau sur deux lignes a les noms des deux, et la plus récente des dates du calendrier."""
    out: dict[str, tuple[list[str], str | None]] = {}
    for row in rows:
        asn = f"AS{row['ASN'].strip().upper().removeprefix('AS')}"
        if asn not in wanted:
            continue
        names, added = out.get(asn, ([], None))
        try:
            on = date.fromisoformat(row["Date"].strip()).isoformat()
        except ValueError:  # « 2024-14-17 »
            on = None
        out[asn] = (_distinct([*names, *filter(None, (n.strip() for n in row["Info"].split(",")))]), max(filter(None, (added, on)), default=None))
    return out


# --- Fichier du dossier -----------------------------------------------------------------------------------------------------------

def kept(case: Case) -> Values:
    """Ce que les pages montrent ; illisible, le fichier est nommé comme les autres et sa copie de secours sert."""
    for path in (case.root / FILE, case.backup_dir / FILE):
        try:
            if data := load_tool_json(path, FILE):
                return Values(data)
        except ToolFileError:
            continue
    return Values(None)


def opened(case: Case) -> Values:
    """Pour y ajouter des valeurs ; ToolFileError si le fichier est illisible ou perdu, au lieu de repartir de rien."""
    return Values(case.require(FILE))


def save(case: Case, values: Values) -> None:
    """Ajoute ces valeurs au fichier. Une valeur que lui a donnée une autre lecture entre-temps reste."""
    from . import db  # db importe ce module

    with db.writing(case):
        before = Values(case.require(FILE)).data
        after = {"format": 1, **{part: {**values.data[part], **before[part]} for part in _PARTS}}
        for asn, entry in values.data["asns"].items():
            old = before["asns"].get(asn, {})
            after["asns"][asn] = {**entry, **old, "dates": {**entry["dates"], **old.get("dates", {})}}
        if after != before:
            case.write_tool(FILE, after)
        values.data = after


# --- IP que la base du dossier n'a pas ----------------------------------------------------------------------------------------

_PAGE_IPS: dict[str, frozenset[str]] = {}  # page de raw/, jamais réécrite → ses IP
_CHECKED: dict[str, tuple] = {}  # dossier → ce qui avait été regardé quand rien n'y manquait


def outside_ips(case: Case) -> set[str]:
    out: set[str] = set()
    for source in OUTSIDE:
        for rel in case.pages(source):
            key = str(case.root / rel)
            if key not in _PAGE_IPS:
                records = [ual_record(rec) for _, rec in tolerant_records(case, rel)]
                if not records:  # vide ou illisible : relue la fois suivante
                    continue
                _PAGE_IPS[key] = frozenset(filter(None, (ipinfo.normalize_ip(v) for u in records for v in (u["client_ip"], u["audit"].get("ClientIPAddress")))))
            out |= _PAGE_IPS[key]
    return out


def learn_outside(case: Case, cfg: Config) -> None:
    """À la fin d'une tâche qui ne refait pas la base, et à l'ouverture du dossier si elle a été interrompue."""
    values = opened(case)
    values.learn(cfg, outside_ips(case))
    save(case, values)


def missing(case: Case, cfg: Config) -> bool:
    """Des IP montrées par une page n'ont pas été lues, alors qu'elles peuvent l'être."""
    def stamp(path):
        try:
            st = path.stat()
            return st.st_mtime_ns, st.st_size
        except OSError:
            return None
    key, seen = str(case.root), (stamp(case.manifest_path), stamp(case.root / FILE), references.stamps(cfg))
    if _CHECKED.get(key) == seen:
        return False
    values, wanted = kept(case), outside_ips(case)
    lost = {name for name in (IPINFO, VPNS, OPENASN) if references.problem(cfg, name)}
    entries = [values.asn(values.ip(ip)["asn"]) for ip in wanted if values.ip(ip) and values.ip(ip)["asn"]]
    if IPINFO not in lost and any(values.ip(ip) is None for ip in wanted) or any({IPINFO, VPNS, OPENASN} - lost - e.get("dates", {}).keys() for e in entries):
        return True
    if not lost:  # tenue par un autre programme, une copie se libère sans changer de date
        _CHECKED[key] = seen
    return False


# --- Étiquettes des connexions -------------------------------------------------------------------------------------------

def signin_labels(values: Values, rows: list[dict]) -> tuple[dict[str, dict[str, tuple[str, list[str]]]], dict[str, str]]:
    """({règle: {raw_ref: (étiquette, détail)}}, {règle: pourquoi elle n'est pas évaluée}). Une connexion de l'audit unifié n'a que le réseau
    affiché ; une d'Entra a aussi celui d'IPinfo pour son IP."""
    hits: dict[str, dict[str, tuple[str, list[str]]]] = {rule: {} for rule in NEEDS}
    unread: set[str] = set()  # fichiers qui ont manqué à au moins une de ces connexions
    for r in rows:
        graph = r["source"] == "graph_signins"
        mine = (values.ip(r["ip"]) or {}).get("asn") if graph else None
        if graph and ipinfo.normalize_ip(r["ip"]) and values.ip(r["ip"]) is None:
            unread.add(IPINFO)
        unread |= {name for asn in (r["asn"], mine) if asn for name in (VPNS, OPENASN) if name not in values.asn(asn).get("dates", {})}
        if found := values.label((r["asn"], mine)):
            hits[HOSTING if found[0] == HOSTING else VPN][r["raw_ref"]] = found
        code = (r["country_code"] or "").upper()
        unread |= {*([COUNTRIES] if code and code not in values.data["countries"] else []),
                   *([AGENTS] if r["user_agent"] and r["user_agent"] not in values.data["user_agents"] else [])}
        if (values.data["countries"].get(code) or {}).get("listed"):
            hits[COUNTRY][r["raw_ref"]] = (COUNTRY, [code])
        if matches := (values.data["user_agents"].get(r["user_agent"] or "") or {}).get("matches"):
            hits[AGENT][r["raw_ref"]] = (AGENT, [f"{m['entry']} ({m['category']})" if m["category"] else m["entry"] for m in matches])
    gaps = {name: reason for name, reason in values.gaps.items() if name in unread}
    return hits, {rule: gap_text(gaps, names) for rule, names in NEEDS.items() if any(n in gaps for n in names)}


def gap_text(gaps: dict[str, str], names: Iterable[str]) -> str:
    """« Liste des pays illisible », les fichiers nommés comme dans la page « Données de référence »."""
    return ", ".join(f"{references.FILES[n].label} {gaps[n]}" for n in names if n in gaps)


# --- Détail du réseau d'une IP --------------------------------------------------------------------------------------------------

def _source(values_date: str | None, name: str) -> str:
    ref = references.FILES[name]
    return f"{ref.source}, {'base' if name == IPINFO else 'liste'} reçue le {day(values_date)}" if values_date else ref.source


def network_view(case: Case, cfg: Config, ip: str) -> list[dict]:
    """[{"title", "lines": [{"label", "value", "source"}]}] : réseau de l'IP selon IPinfo, puis celui d'Entra quand il est autre."""
    from . import countries, db  # db importe ce module

    values, na = kept(case), "non disponible"
    mine = values.ip(ip)
    why = NOT_READ + (references.problem(cfg, IPINFO) or "pas encore lue") if mine is None else None

    def lines(asn: str | None, operator: str | None, code: str | None, base: str) -> list[dict]:
        entry = values.asn(asn)
        dates = entry.get("dates", {})
        added = f" (ajouté à la liste le {day(entry['vpn_added'])})" if entry.get("vpn_added") else ""
        vpns = ", ".join(entry["vpn"]) + added if entry.get("vpn") else "aucun" if VPNS in dates else na
        out = [("Opérateur", why or operator or na, base), ("ASN", why or asn or na, base), ("Pays", why or countries.display(code) or na, base)]
        if not why:
            out += [("Type", values.kind(asn) or na, _source(dates.get(OPENASN), OPENASN)), ("VPN connus", vpns, _source(dates.get(VPNS), VPNS))]
        return [{"label": label, "value": value, "source": source} for label, value, source in out]
    found = [{"title": "Selon IPinfo", "lines": lines((mine or {}).get("asn"), (mine or {}).get("as_name"), (mine or {}).get("country_code"),
                                                       _source((mine or {}).get("date"), IPINFO))}]
    why = None
    for r in db.query(case, "SELECT DISTINCT asn, country_code FROM signins WHERE ip = ? AND source = 'graph_signins' AND asn IS NOT NULL ORDER BY asn, country_code",
                      [ipinfo.normalize_ip(ip) or ip]) if case.db_path.exists() else []:
        if r["asn"] != (mine or {}).get("asn"):
            made = lines(r["asn"], values.operator(r["asn"]), r["country_code"], "Entra")
            made[0]["source"] = _source(values.asn(r["asn"]).get("dates", {}).get(IPINFO), IPINFO)
            found.append({"title": "Selon Entra", "lines": made})
    return found


# --- Sources et dates citées -----------------------------------------------------------------------------------------------------

def _dates(values: Values, name: str) -> list[str]:
    data = values.data
    if name == COUNTRIES:
        return [e["date"] for e in data["countries"].values()]
    if name == AGENTS:
        return [e["date"] for e in data["user_agents"].values()]
    return [d for e in data["asns"].values() if (d := e["dates"].get(name))] + ([e["date"] for e in data["ips"].values()] if name == IPINFO else [])


_CITED = {IPINFO: ("Opérateurs et pays des IP", "CC BY-SA 4.0", "base"), VPNS: ("VPN d'un réseau", None, "liste"), OPENASN: ("Types de réseau", "CC0", "liste"),
          COUNTRIES: ("Pays en liste noire", None, "liste"), AGENTS: ("User agents signalés", None, "liste")}


def citations(case: Case, rows: Iterable[dict]) -> list[str]:
    """Sources, avec les dates du dossier, de ce que donnent ces lignes : opérateur, type de réseau, étiquette. Aucune sinon."""
    used: set[str] = set()
    for r in rows:
        org = str(r.get("as_name") or r.get("organization") or "")
        if org and not org.startswith((NOT_READ, "non disponible")):
            used.add(IPINFO)
        if note := r.get("network_note"):
            used |= {*([OPENASN] if not note.startswith(UNCLASSED) else []), *([VPNS] if "VPN connus" in note else [])}
        for f in r.get("flags") or ():
            rule = f.partition(":")[0]
            used |= {IPINFO, VPNS, OPENASN} if rule in (VPN, REPORTED, HOSTING) else {COUNTRIES} if rule == COUNTRY else {AGENTS} if rule == AGENT else set()
    values, out = kept(case) if used else None, []
    for name, (what, licence, kind) in _CITED.items():
        days = sorted(_dates(values, name)) if name in used else []
        if days:
            first, last = day(days[0]), day(days[-1])
            when = f"{kind} reçue le {first}" if first == last else f"{kind}s reçues du {first} au {last}"
            ref = references.FILES[name]
            out.append(f"{what} : {', '.join(filter(None, (f'{ref.source} ({ref.page})', licence, when)))}.")
    return out
