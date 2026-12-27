"""Exports dans les mises en forme de Microsoft.

Console web : le fichier que donne le téléchargement du portail en français, colonnes et
écriture des valeurs relevées sur de vrais téléchargements. Ligne de commande :
ce que donne PowerShell. Les en-têtes mêlent français et anglais comme ceux du portail :
ne pas les corriger. Une valeur absente des exemples garde son écriture Graph.
"""

from __future__ import annotations

import json
from collections import Counter

from . import applications, db, entry, synthesis, tables
from .case import Case
from .normalize import ual_record
from .raw_records import RawRecords, dump
from .sheets import Column, Sheet, csv_bytes, xlsx_bytes
from .timeutil import parse_utc, to_iso

LAYOUTS = ("console", "commande")
SOURCES = ("signins", "ual", "entra_audit")
UAL_SOURCES = tables.UAL_SOURCES
# Sources que chaque tableau peut contenir ; un tableau absent n'a jamais d'enregistrement exportable.
TABLE_SOURCES = {
    "sessions": ("signins", "ual"), "signins": ("signins", "ual"), "entry_failures": ("signins", "ual"),
    "activity": ("ual", "entra_audit"), "account_persistance": ("ual", "entra_audit"),
    "account_admin": ("ual", "entra_audit"), "account_propagation": ("ual",), "account_securite": ("ual", "entra_audit"),
    "timeline": SOURCES,
    "entra_audit": ("entra_audit",), "entry_audit": ("entra_audit",), "entry_mails": ("ual",), "entry_teams": ("ual",),
    **{t: ("ual",) for t in (*tables.EXFILTRATION_TABLES, "exfiltration_shared", applications.EVENTS) if t != "exfiltration_forwarding"},
}
NOTHING = "Aucune ligne filtrée n'a d'enregistrement Microsoft à exporter : aucun fichier."


def source_of(raw_ref: str | None) -> str | None:
    """Source d'un enregistrement d'après le dossier où il a été lu : une connexion de l'UAL va dans l'UAL."""
    folder = (raw_ref or "").split("/")[1] if (raw_ref or "").startswith("raw/") else None
    return "ual" if folder in UAL_SOURCES else folder if folder in SOURCES else None


# --- Enregistrements des lignes ---------------------------------------------------------------------------

def refs_of(case: Case, table: str, rows: list[dict]) -> list[list[str]]:
    """Références brutes de chaque ligne : la sienne, celles des connexions qu'elle regroupe, ou celles des deux journaux dont vient une
    ligne réunie de la Timeline (timeline.view)."""
    if table == "entry_failures":
        end = entry.end_of(case)
        groups: dict[tuple, list[str]] = {}
        for s in db.signins_of(case) if end else []:
            if s["success"] is False and s["ts_utc"] and s["ts_utc"] < to_iso(end):
                groups.setdefault((s["ip"], s["error_code"]), []).append(s["raw_ref"])
        return [groups.get((r["ip"], r["error_code"]), []) for r in rows]
    if table in ("sessions", "timeline"):
        by_session: dict[str, list[str]] = {}
        for s in db.signins_of(case):
            by_session.setdefault(s["session_key"], []).append(s["raw_ref"])
        return [by_session.get(r["session_key"], []) if r.get("session_key") else r.get("refs") or [r.get("raw_ref")] for r in rows]
    if table in synthesis.TABLES:
        return [r.get("refs") or [] for r in rows]
    if table == "account_securite":  # les événements de l'action, rattachés compris
        return [[r.get("raw_ref"), *(e["raw_ref"] for e in r.get("linked") or [])] for r in rows]
    return [[r.get("raw_ref")] for r in rows]


def records_of(case: Case, table: str, rows: list[dict], records=None) -> tuple[dict[str, list[dict]], int]:
    """Enregistrements par source, chacun une fois, et nombre de lignes qui n'en ont aucun. records : lus comme par RawRecords
    (masqués dans un rapport anonymisé)."""
    raw = records or RawRecords(case)
    found: dict[str, list[dict]] = {s: [] for s in SOURCES}
    seen, left_out = set(), 0
    for refs in refs_of(case, table, rows):
        usable = [(source_of(ref), rec) for ref in refs if source_of(ref) and (rec := raw.get(ref)) is not None]
        # Une ligne dont l'enregistrement ne se lit pas est annoncée à part, pas comme sans enregistrement.
        left_out += not usable and not any(raw.lost(ref) for ref in refs)
        for source, record in usable:
            # Même événement lu par deux recherches (activité et persistance) : même identifiant.
            ident = ual_record(record)["id"] if source == "ual" else record.get("id")
            key = (source, ident or id(record))
            if key not in seen:
                seen.add(key)
                found[source].append(record)
    return found, left_out


# --- Écriture des valeurs -----------------------------------------------------------------------------------

def _get(record, path: str):
    for part in path.split("."):
        record = record.get(part) if isinstance(record, dict) else None
    return record


def _plain(value):
    """Valeur telle que Graph la donne : booléens en minuscules, objet ou liste en JSON."""
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (dict, list)):
        return json.dumps(value, ensure_ascii=False)
    return value


def _sheet(title: str, columns: list[tuple[str, object]], records: list[dict], dates=()) -> Sheet:
    """columns : (en-tête, chemin Graph ou fonction). Les en-têtes peuvent se répéter, pas les identifiants.

    Une colonne de JSON (AuditData, champ imbriqué) est de type « json » : elle ne compte pas dans
    la hauteur des lignes du .xlsx.
    """
    values = [[read(r) if callable(read) else _get(r, read) for _, read in columns] for r in records]
    nested = {i for row in values for i, v in enumerate(row) if isinstance(v, (dict, list))}
    cols = [Column(str(i), header, "date" if header in dates else "json" if header == AUDIT_DATA or i in nested
                   else "text") for i, (header, _) in enumerate(columns)]
    return Sheet(title, cols, [{str(i): _plain(v) for i, v in enumerate(row)} for row in values])


def csv_file(sheet: Sheet) -> bytes:
    """CSV d'une mise en forme Microsoft : toujours la virgule, celle du portail."""
    return csv_bytes(sheet, ",", header="header")


# --- UAL --------------------------------------------------------------------------------------------------

def _ual(name: str, *envelope: str):
    """Champ d'AuditData ; à défaut celui de l'enveloppe (Graph, puis Search-UnifiedAuditLog)."""
    def read(record):
        value = ual_record(record)["audit"].get(name)
        return value if value is not None else next((record[k] for k in envelope if record.get(k) is not None), None)
    return read


def _ual_date(record) -> str | None:
    value = _ual("CreationTime", "createdDateTime", "CreationDate")(record)
    return parse_utc(str(value)).strftime("%Y-%m-%dT%H:%M:%S.%f") + "0Z" if value else None


AUDIT_DATA = "AuditData"


def _audit_data(record) -> str:
    raw = record.get("auditData", record.get("AuditData"))
    return raw if isinstance(raw, str) else dump(raw or {})


ADMIN_UNIT_NAMES = "AssociatedAdminUnitsNames"
_USER = _ual("UserId", "userPrincipalName", "UserIds")


def ual_console(records: list[dict]) -> Sheet:
    return _sheet("UAL", [
        ("RecordId", _ual("Id", "id", "Identity")), ("CreationDate", _ual_date), ("RecordType", _ual("RecordType")),
        ("Operation", _ual("Operation", "operation", "Operations")), ("UserId", _USER), ("AuditData", _audit_data),
        ("AssociatedAdminUnits", _ual("AssociatedAdminUnits")), (ADMIN_UNIT_NAMES, lambda r: None)],
        records, dates={"CreationDate"})


def ual_command(records: list[dict]) -> Sheet:
    return _sheet("UAL", [
        ("CreationDate", _ual_date), ("UserIds", _USER),
        ("RecordType", lambda r: r.get("auditLogRecordType") or r.get("RecordType")), ("AuditData", _audit_data)],
        records, dates={"CreationDate"})


# --- Connexions, console web ---------------------------------------------------------------------------------

STATUS = {0: "Opération réussie",
          **dict.fromkeys((230116, 50011, 50053, 50057, 50126, 50132, 50133, 50173, 65002, 70000), "Échec"),
          **dict.fromkeys((50140, 9002341), "Interrompu")}


def _wording(path: str, texts: dict):
    def read(record):
        value = _get(record, path)
        return texts.get(value, value) if isinstance(value, (str, int)) else value
    return read


def _location(record) -> str | None:
    place = record.get("location") or {}
    return ", ".join(str(place[k]) for k in ("city", "state", "countryOrRegion") if place.get(k)) or None


SIGNIN_DATE = "Date (UTC)"
SIGNIN_COLUMNS = [
    (SIGNIN_DATE, "createdDateTime"), ("ID de requête", "id"), ("Agent utilisateur", "userAgent"),
    ("ID de corrélation", "correlationId"), ("Identifiant utilisateur", "userId"), ("Utilisateur", "userDisplayName"),
    ("Nom d'utilisateur", "userPrincipalName"), ("Type d'utilisateur", "userType"),
    ("Type d’accès client croisée", "crossTenantAccessType"), ("Type de jeton entrant", "incomingTokenType"),
    ("Protocole d'authentification", "authenticationProtocol"), ("Identificateur de jeton unique", "uniqueTokenIdentifier"),
    ("Méthode de transfert d’origine", "originalTransferMethod"),
    ("Type d’informations d’identification du client", "clientCredentialType"),
    ("Protection par jeton – Session de connexion", "tokenProtectionStatusDetails.signInSessionStatus"),
    ("Protection par jeton\u00a0: code de statut de la session de connexion",
     _wording("tokenProtectionStatusDetails.signInSessionStatusCode", {0: None})),
    ("Application", "appDisplayName"), ("ID d'application ", "appId"),
    ("ID de locataire du propriétaire de l'application", "appOwnerTenantId"), ("Ressource", "resourceDisplayName"),
    ("ID de ressource ", "resourceId"), ("ID du locataire de la ressource", "resourceTenantId"),
    ("ID de locataire du propriétaire de ressource", "resourceOwnerTenantId"),
    ("ID de locataire d'accueil", "homeTenantId"), ("Nom de client d'accueil", "homeTenantName"),
    ("Adresse IP", "ipAddress"), ("Emplacement", _location),
    ("Statut", lambda r: STATUS.get(_get(r, "status.errorCode"))),
    ("Code d'erreur de connexion", _wording("status.errorCode", {0: None})),
    ("Raison de l'échec", "status.failureReason"),
    ("Application cliente", _wording("clientAppUsed", {
        "Mobile Apps and Desktop clients": "Applications mobiles et clients de bureau", "Browser": "Navigateur",
        "Unknown": "Inconnu", "Other clients": "Autres clients"})),
    ("ID de l'appareil", "deviceDetail.deviceId"), ("Navigateur", "deviceDetail.browser"),
    ("Système d'exploitation", "deviceDetail.operatingSystem"), ("Conforme", "deviceDetail.isCompliant"),
    ("Géré", "deviceDetail.isManaged"), ("Type de connexion", "deviceDetail.trustType"),
    ("Résultat de l’authentification multifacteur", "status.additionalDetails"),
    ("Méthode d’authentification multifacteur", "mfaDetail.authMethod"),
    ("Détails de l’authentification multifacteur", "mfaDetail.authDetail"),
    ("Exigence d’authentification", _wording("authenticationRequirement", {
        "singleFactorAuthentication": "Authentification à facteur unique"})),
    ("Identificateur de connexion", "signInIdentifier"), ("ID de session", "sessionId"),
    ("Adresse IP (vue par la ressource)", "ipAddressFromResourceProvider"),
    ("Par l’intermédiaire de l’accès global sécurisé", "isThroughGlobalSecureAccess"),
    ("Adresse\u00a0IP d’accès global sécurisé", "globalSecureAccessIpAddress"),
    ("Numéro de système autonome", "autonomousSystemNumber"), ("Signalé pour révision", "flaggedForReview"),
    ("Type d'émetteur de jeton", _wording("tokenIssuerType", {"AzureAD": "Microsoft Entra\u00a0ID"})),
    ("Type de jeton entrant", _wording("incomingTokenType", {
        "none": "None", "primaryRefreshToken": "Jeton d’actualisation principal"})),
    ("Nom de l'émetteur de jeton", "tokenIssuerName"), ("Latence", "processingTimeInMilliseconds"),
    ("Accès conditionnel", _wording("conditionalAccessStatus", {
        "notApplied": "Non appliqué", "success": "Opération réussie"})),
    ("Type d’identité managée", _wording("managedServiceIdentity.msiType", {"none": "Aucun"})),
    ("ID de la ressource associée", "managedServiceIdentity.associatedResourceId"),
    ("ID de jetons fédérés", "managedServiceIdentity.federatedTokenId"),
    ("Émetteur de jetons fédérés", "managedServiceIdentity.federatedTokenIssuer"),
]


def signins_console(records: list[dict], title: str = "Connexions") -> Sheet:
    return _sheet(title, SIGNIN_COLUMNS, records, dates={SIGNIN_DATE})


def _interactive(record: dict) -> bool:
    value = record.get("isInteractive")
    return value if value is not None else "interactiveUser" in (record.get("signInEventTypes") or [])


# --- Audit Entra, console web -----------------------------------------------------------------------------------

MAX_TARGETS, MAX_PROPERTIES, MAX_DETAILS = 3, 5, 6
USER_AGENT = "Agent utilisateur"


def _targets(record) -> list[dict]:
    return [t for t in record.get("targetResources") or [] if isinstance(t, dict)]


def _nth(items, n: int, key: str):
    return items[n].get(key) if n < len(items) else None


def _actor(record) -> tuple[str | None, dict]:
    """(« user » ou « app », ses champs) : l'utilisateur d'abord, comme db.audit_actor."""
    init = record.get("initiatedBy") or {}
    for kind in ("user", "app"):
        if any((init.get(kind) or {}).values()):
            return kind, init[kind]
    return None, {}


def _by(field: str, *kinds: str):
    def read(record):
        kind, actor = _actor(record)
        return actor.get(field) if kind in kinds else None
    return read


def _audit_columns() -> list[tuple[str, object]]:
    columns = [
        (SIGNIN_DATE, lambda r: (r.get("activityDateTime") or "").replace("Z", "+00:00") or None),
        ("CorrelationId", "correlationId"), ("Service", "loggedByService"), ("Catégorie", "category"),
        ("Activité", "activityDisplayName"), ("Résultat", _wording("result", {"success": "Success", "failure": "Failure"})),
        ("ResultReason", "resultReason"), (USER_AGENT, "userAgent"),
        ("ActorType", lambda r: {"user": "Utilisateur", "app": "Application"}.get(_actor(r)[0])),
        ("ActorDisplayName", _by("displayName", "user", "app")), ("ActorObjectId", _by("id", "user")),
        ("ActorUserPrincipalName", _by("userPrincipalName", "user")), ("IPAddress", _by("ipAddress", "user")),
        ("ActorHomeTenantId", _by("homeTenantId", "user")), ("ActorHomeTenantName", _by("homeTenantName", "user")),
        ("ActorServicePrincipalId", _by("servicePrincipalId", "app")),
        ("ActorServicePrincipalName", _by("servicePrincipalName", "app")),
    ]
    for t in range(MAX_TARGETS):
        for name, key in ((f"Target{t + 1}Type", "type"), (f"Target{t + 1}DisplayName", "displayName"),
                          (f"Target{t + 1}ObjectId", "id"), (f"Cible{t + 1}UserPrincipalName", "userPrincipalName")):
            columns.append((name, lambda r, t=t, key=key: _nth(_targets(r), t, key)))
        for p in range(MAX_PROPERTIES):
            for name, key in (("Name", "displayName"), ("OldValue", "oldValue"), ("NewValue", "newValue")):
                columns.append((f"Target{t + 1}ModifiedProperty{p + 1}{name}", lambda r, t=t, p=p, key=key: _nth(
                    _nth(_targets(r), t, "modifiedProperties") or [], p, key)))
    for d in range(MAX_DETAILS):
        for name, key in (("Key", "key"), ("Value", "value")):
            columns.append((f"AdditionalDetail{d + 1}{name}",
                            lambda r, d=d, key=key: _nth(r.get("additionalDetails") or [], d, key)))
    return columns


AUDIT_COLUMNS = _audit_columns()


def audit_console(records: list[dict]) -> Sheet:
    return _sheet("Audit Entra", AUDIT_COLUMNS, records, dates={SIGNIN_DATE})


def _overflows(record: dict) -> bool:
    targets = _targets(record)
    return (len(targets) > MAX_TARGETS or len(record.get("additionalDetails") or []) > MAX_DETAILS
            or any(len(t.get("modifiedProperties") or []) > MAX_PROPERTIES for t in targets))


# --- Entra, ligne de commande ---------------------------------------------------------------------------------

def entra_command(source: str, records: list[dict]) -> Sheet:
    """Une colonne par champ de premier niveau, dans l'ordre où les enregistrements les donnent."""
    names = list(dict.fromkeys(name for r in records for name in r))
    return _sheet("Connexions" if source == "signins" else "Audit Entra",
                  [(n, lambda r, n=n: r.get(n)) for n in names], records, dates={"createdDateTime", "activityDateTime"})


# --- Export -----------------------------------------------------------------------------------------------------

def _plural(n: int, one: str, many: str) -> str:
    return f"{n} {one if n == 1 else many}"


def _console_notices(found: dict[str, list[dict]]) -> list[str]:
    notes, empty = [], []
    if found["ual"]:
        empty.append(f"{ADMIN_UNIT_NAMES} (UAL)")
    if found["entra_audit"] and not any(r.get("userAgent") for r in found["entra_audit"]):
        empty.append(f"{USER_AGENT} (Audit Entra)")
    if empty:
        notes.append(f"Colonnes du portail laissées vides, non collectées : {', '.join(empty)}.")
    unknown = Counter(code for r in found["signins"] if (code := _get(r, "status.errorCode")) not in STATUS)
    if unknown:
        codes = ", ".join(str(c) if c is not None else "absent" for c in sorted(unknown, key=str))
        notes.append(f"« Statut » laissé vide pour {_plural(unknown.total(), 'connexion', 'connexions')}, "
                     f"code d'erreur inconnu : {codes}.")
    over = sum(_overflows(r) for r in found["entra_audit"])
    if over:
        notes.append(f"{_plural(over, 'événement', 'événements')} d'audit Entra dépasse{'' if over == 1 else 'nt'} ce que le portail écrit "
                     f"({MAX_TARGETS} cibles, {MAX_PROPERTIES} propriétés modifiées par cible, {MAX_DETAILS} détails) : "
                     "le reste est dans la mise en forme ligne de commande.")
    return notes


def build(case: Case, table: str, rows: list[dict], layout: str,
          sources: list[str] | None = None, records=None) -> tuple[list[tuple[str, Sheet]], list[str]]:
    """Feuilles non vides (nom de source, feuille) et ce que l'outil doit annoncer."""
    found, left_out = records_of(case, table, rows, records)
    found = {s: records if sources is None or s in sources else [] for s, records in found.items()}
    signins, ual, audit = (found[s] for s in SOURCES)
    if layout == "console":
        direct = [r for r in signins if _interactive(r)]
        other = [r for r in signins if not _interactive(r)]
        sheets = [("signins-interactive", direct, signins_console(direct, "Connexions interactives")),
                  ("signins-noninteractive", other, signins_console(other, "Connexions non interactives")),
                  ("ual", ual, ual_console(ual)), ("entra_audit", audit, audit_console(audit))]
        notices = _console_notices(found)
    else:
        sheets = [("signins", signins, entra_command("signins", signins)), ("ual", ual, ual_command(ual)),
                  ("entra_audit", audit, entra_command("entra_audit", audit))]
        notices = []
    if left_out:
        notices.insert(0, f"{_plural(left_out, 'ligne laissée', 'lignes laissées')} de côté, sans enregistrement de connexion, "
                          "d'UAL ou d'audit Entra.")
    kept = [(name, sheet) for name, records, sheet in sheets if records]
    return kept, notices if kept else [NOTHING, *notices]


def files(case: Case, table: str, rows: list[dict], fmt: str, layout: str,
          sources: list[str] | None) -> tuple[list[tuple[str | None, bytes]], list[str]]:
    """(suffixe, contenu) de chaque fichier, et les annonces. Un .xlsx réunit les sources ; en CSV, un fichier
    chacune, et un suffixe (la source) dès qu'il y en a plusieurs."""
    sheets, notices = build(case, table, rows, layout, sources)
    if fmt == "xlsx":
        return [(None, xlsx_bytes([s for _, s in sheets]))] if sheets else [], notices
    return [(name if len(sheets) > 1 else None, csv_file(s)) for name, s in sheets], notices
