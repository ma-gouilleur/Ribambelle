"""Lecture des pages brutes et normalisation en lignes de la table signins.

Règle centrale : une valeur absente de la source reste None (NULL en base,
« non disponible » à l'écran). On ne la déduit jamais.  pays et ASN des connexions UAL, tirés d'IPinfo Lite à partir de
ClientIP, parce que l'UAL ne contient que l'IP."""

from __future__ import annotations

import json
import re
from collections.abc import Iterator

from .ipinfo import normalize_ip
from .timeutil import iso_or_none

SIGNIN_COLUMNS = (
    "event_id", "ts_utc", "upn", "ip", "country_code", "asn", "as_name", "os", "browser",
    "user_agent", "app", "client_app", "interactive", "success", "error_code", "auth_detail",
    "ca_status", "session_id", "session_key", "source", "raw_ref", "country_tie", "asn_tie", "resource",
    "device_name",
    # deviceId d'Entra ; « » : lu, et la connexion n'en porte pas ; NULL : jamais lu (base ancienne, page perdue).
    "device_id",
    # Signaux de Microsoft lus par les règles. « », 0 ou liste vide : lu, sans valeur ;
    # NULL : jamais lu (audit unifié, base ancienne, page perdue). mfa_* : nombre d'étapes de la MFA de la connexion.
    "auth_protocol", "transfer_method", "risk_types", "mfa_declined", "mfa_no_answer", "mfa_passed",
    # Identifiant du jeton obtenu, sensible à la casse ; NULL : non donné, ou jamais lu.
    "token_id",
    # Identifiant public de l'application et tenant qui la possède, sans la casse ; l'audit unifié n'a que le premier.
    "app_id", "app_owner",
    # Identifiant Entra de qui s'est connecté, sans la casse ; NULL : jamais lu, ou vide sur certains échecs.
    "user_id",
    # Numéro de corrélation, sans la casse, commun à une connexion et à l'enregistrement d'un appareil (correlation.py).
    "correlation_id",
)


def _s(value) -> str | None:
    """Chaîne non vide, sinon None. Graph renvoie souvent "" pour « absent »."""
    if value is None:
        return None
    text = str(value).strip()
    return text or None


def session_key(session_id: str | None, ip: str | None, ts_utc: str) -> str:
    """Clé de regroupement : le sessionId, ou une pseudo-session IP + jour UTC."""
    if session_id:
        return session_id
    return f"nosession:{ip or ''}:{ts_utc[:10]}"


# --- Pages brutes ----------------------------------------------------------

def iter_page_records(body: bytes) -> Iterator[tuple[int, dict]]:
    """Enregistrements d'une page brute, avec leur index dans la page.

    Trois formes : réponse Graph {"value": [...]}, ligne du pont EXO
    {"type": "page", "records": [...]}, ou liste JSON.
    """
    data = json.loads(body.decode("utf-8-sig"))
    if isinstance(data, dict):
        items = data.get("value", data.get("records", []))
    else:
        items = data
    for i, item in enumerate(items or []):
        if isinstance(item, dict):
            yield i, item


# --- Sign-ins Graph (beta) ------------------------------------------------

def _auth_detail(details) -> str | None:
    parts = []
    for d in details or []:
        method = _s(d.get("authenticationMethod"))
        result = d.get("succeeded")
        detail = _s(d.get("authenticationStepResultDetail"))
        if not method and not detail:
            continue
        label = method or "?"
        if result is not None:
            label += " (réussi)" if result else " (échec)"
        if detail:
            label += f" : {detail}"
        parts.append(label)
    return "; ".join(parts) or None


# Résultat d'une étape de la MFA. Microsoft ne documente que ces morceaux de phrase, d'où une recherche dans le texte, sans la
# casse. Une MFA reprise du jeton (« satisfied by… ») ou sautée (« skipped… ») n'a envoyé aucune notification : pas validée.
_MFA_STEPS = {
    # « MFA denied » seul : une demande que l'utilisateur a signalée comme suspecte.
    "mfa_declined": re.compile(r"user declined the authentication|^\s*MFA\s+denied[\s.,;:!]*$", re.IGNORECASE),
    "mfa_no_answer": re.compile(r"user (?:did not|didn['’]t) respond to mobile app notification", re.IGNORECASE),
    "mfa_passed": re.compile(r"^(?!.*(?:satisfied by|skipped)).*\bMFA\b.*(?:completed in (?:Azure AD|the cloud)|successfully completed)",
                             re.IGNORECASE | re.DOTALL),
}


def _mfa_steps(details) -> dict[str, int]:
    texts = [_s(d.get("authenticationStepResultDetail")) or "" for d in details or []]
    return {column: sum(1 for t in texts if found.search(t)) for column, found in _MFA_STEPS.items()}


def graph_signin_row(rec: dict, raw_ref: str, geo: dict[str, dict]) -> dict:
    ts = iso_or_none(rec.get("createdDateTime"))
    ip = normalize_ip(rec.get("ipAddress")) or _s(rec.get("ipAddress"))
    status = rec.get("status") or {}
    code = status.get("errorCode")
    asn_num = rec.get("autonomousSystemNumber")
    asn = f"AS{asn_num}" if isinstance(asn_num, int) and asn_num > 0 else None
    # Nom d'ASN : Graph ne le donne pas. On le prend dans IPinfo seulement si
    # IPinfo attribue cette IP au même ASN que Graph ; sinon il reste absent.
    g = geo.get(ip or "") or {}
    as_name = g.get("as_name") if asn and g.get("asn") == asn else None
    device = rec.get("deviceDetail") or {}
    location = rec.get("location") or {}
    session_id = _s(rec.get("sessionId"))
    interactive = rec.get("isInteractive")
    if interactive is None:
        types = rec.get("signInEventTypes") or []
        if "interactiveUser" in types:
            interactive = True
        elif "nonInteractiveUser" in types:
            interactive = False
    return {
        "event_id": _s(rec.get("id")),
        "ts_utc": ts,
        "upn": (_s(rec.get("userPrincipalName")) or "").lower() or None,
        "ip": ip,
        "country_code": _s(location.get("countryOrRegion")),
        "asn": asn,
        "as_name": as_name,
        "os": _s(device.get("operatingSystem")),
        "browser": _s(device.get("browser")),
        "user_agent": _s(rec.get("userAgent")),
        "app": _s(rec.get("appDisplayName")),
        "client_app": _s(rec.get("clientAppUsed")),
        "interactive": interactive,
        "success": (code == 0) if isinstance(code, int) else None,
        "error_code": str(code) if code is not None else None,
        "auth_detail": _auth_detail(rec.get("authenticationDetails")),
        "ca_status": _s(rec.get("conditionalAccessStatus")),
        "session_id": session_id,
        "session_key": session_key(session_id, ip, ts),
        "source": "graph_signins",
        "raw_ref": raw_ref,
        "country_tie": None,  # pays Entra : jamais d'égalité
        "asn_tie": None,
        "resource": _s(rec.get("resourceDisplayName")),
        # Nom du poste ; « {PII Removed} » (poste hors du tenant, masqué par Microsoft) gardé tel quel.
        "device_name": _s(device.get("displayName")),
        "device_id": _s(device.get("deviceId")) or "",
        "auth_protocol": _s(rec.get("authenticationProtocol")) or "",
        "transfer_method": _s(rec.get("originalTransferMethod")) or "",
        "risk_types": [t for v in rec.get("riskEventTypes_v2") or [] if (t := _s(v))],
        **_mfa_steps(rec.get("authenticationDetails")),
        "token_id": _s(rec.get("uniqueTokenIdentifier")),
        "app_id": (_s(rec.get("appId")) or "").lower() or None,
        "app_owner": (_s(rec.get("appOwnerTenantId")) or "").lower() or None,
        "user_id": guid_of(rec.get("userId")),
        "correlation_id": correlation_id(rec),
    }


# --- Enregistrements UAL (Graph auditLogQuery ou Search-UnifiedAuditLog) ------

def ual_record(rec: dict) -> dict:
    """Vue commune d'un enregistrement UAL, quelle que soit l'API d'origine."""
    audit = rec.get("auditData", rec.get("AuditData"))
    if isinstance(audit, str):
        try:
            audit = json.loads(audit)
        except json.JSONDecodeError:
            audit = {}
    audit = audit or {}
    operation = _s(rec.get("operation") or rec.get("Operations") or audit.get("Operation"))
    ts = iso_or_none(audit.get("CreationTime") or rec.get("createdDateTime") or rec.get("CreationDate"))
    return {
        "id": _s(audit.get("Id") or rec.get("id") or rec.get("Identity")),
        "ts_utc": ts,
        "operation": operation,
        "record_type": _s(rec.get("auditLogRecordType") or rec.get("RecordType") or audit.get("RecordType")),
        "upn": (_s(audit.get("UserId") or rec.get("userPrincipalName") or rec.get("UserIds")) or "").lower() or None,
        "client_ip": _s(audit.get("ClientIP") or rec.get("clientIp") or audit.get("ClientIPAddress")),
        "audit": audit,
    }


def _named(items, name: str) -> str | None:
    for item in items or []:
        if isinstance(item, dict) and item.get("Name") == name:
            return _s(item.get("Value"))
    return None


def ual_session_id(audit: dict) -> str | None:
    """Ordre de Hunt.sql (Analyzer, l. 72-75) : SessionId, AADSessionId, DeviceProperties."""
    return (
        _s(audit.get("SessionId"))
        or _s((audit.get("AppAccessContext") or {}).get("AADSessionId"))
        or _named(audit.get("DeviceProperties"), "SessionId")
    )


def ual_session_ids(audit: dict) -> frozenset[str]:
    """Identifiants de session de tous les champs où Microsoft en écrit un, sans la casse : ceux de la racine et d'AppAccessContext
    peuvent différer, et un événement est alors des deux sessions."""
    context = audit.get("AppAccessContext")
    found = (audit.get("SessionId"), context.get("AADSessionId") if isinstance(context, dict) else None, _named(audit.get("DeviceProperties"), "SessionId"))
    return frozenset(s.lower() for v in found if (s := _s(v)))


def entra_session_ids(record: dict) -> frozenset[str]:
    """Le même pour un événement de l'audit Entra : la session de qui l'a fait, sans la casse. Documentée dans la version beta de Graph seulement ; lu
    en v1.0, ou quand Microsoft ne la donne pas, vide."""
    linked = (record.get("initiatedBy") or {}).get("linkableIdentifiers")
    found = _s(linked.get("sessionId")) if isinstance(linked, dict) else None
    return frozenset({found.lower()}) if found else frozenset()


def correlation_id(record: dict) -> str | None:
    """Numéro de corrélation d'un enregistrement d'Entra, sans la casse : correlationId, ou InterSystemsId dans l'audit unifié."""
    return (_s(record.get("correlationId") or record.get("InterSystemsId")) or "").lower() or None


# --- Qui a fait un événement ----------------------------------------------------------------------

EMPTY_ID = "00000000-0000-0000-0000-000000000000"  # Microsoft le met sur certains échecs de connexion
_PERSON = re.compile(r"(?:user_)?([0-9a-f]{8})-?([0-9a-f]{4})-?([0-9a-f]{4})-?([0-9a-f]{4})-?([0-9a-f]{12})", re.IGNORECASE)
_NUMBER = re.compile(r"(?:.*\|)?([0-9a-f]{16})(?:@live\.com)?", re.IGNORECASE)
_NOT_A_PERSON = ("5", "6", "application", "serviceprincipal")  # UserType : la clé est celle d'une application


def guid_of(value) -> str | None:
    """Identifiant Entra écrit avec ses tirets, sans la casse ; aussi de sa forme « user_ » sans tirets. L'identifiant vide n'en est pas un."""
    m = _PERSON.fullmatch(str(value or "").strip())
    found = "-".join(m.groups()).lower() if m else None
    return None if found == EMPTY_ID else found


def ual_keys(audit: dict) -> tuple[frozenset[str], frozenset[str]]:
    """(identifiants Entra, numéros internes) de la personne qui a fait un événement de l'audit unifié ; vides pour une application, ou quand
    Microsoft ne donne ni l'un ni l'autre. Le numéro est écrit seul ou dans une chaîne de SharePoint."""
    actors = [str(a.get("ID") or "") for a in audit.get("Actor") or [] if isinstance(a, dict)] if isinstance(audit.get("Actor"), list) else []
    if str(audit.get("UserType") or "").strip().lower() in _NOT_A_PERSON or any(a.lower().startswith("serviceprincipal") for a in actors):
        return frozenset(), frozenset()
    context = audit.get("AppAccessContext")
    apps = {guid_of(v) for v in (audit.get("ClientAppId"), audit.get("AppId"), audit.get("ApplicationId"), context.get("ClientAppId") if isinstance(context, dict) else None)}
    said = [str(v or "").strip() for v in (audit.get("UserKey"), audit.get("UserId"), *actors)]
    return frozenset({g for v in said if (g := guid_of(v))} - apps), frozenset(m[1].lower() for v in said if (m := _NUMBER.fullmatch(v)))


def ual_signin_row(rec: dict, raw_ref: str, geo: dict[str, dict], operations: dict[str, bool]) -> dict | None:
    """Connexion tirée d'un enregistrement UAL UserLoggedIn / UserLoginFailed.

    operations : {nom d'opération: succès}. Le succès se lit sur l'opération,
    pas sur ResultStatus : pour les ouvertures de session STS, « Succeeded »
    indique seulement que l'appel HTTP a réussi (doc Management Activity API).
    """
    u = ual_record(rec)
    if u["operation"] not in operations or not u["ts_utc"]:
        return None
    audit = u["audit"]
    ip = normalize_ip(u["client_ip"]) or u["client_ip"]
    g = geo.get(ip or "") or {}
    ext = audit.get("ExtendedProperties")
    dev = audit.get("DeviceProperties")
    method = _named(ext, "UserAuthenticationMethod")
    request_type = _named(ext, "RequestType")
    auth_parts = [p for p in (f"RequestType : {request_type}" if request_type else None,
                              f"UserAuthenticationMethod : {method}" if method else None) if p]
    session_id = ual_session_id(audit)
    error_number = _s(audit.get("ErrorNumber"))
    return {
        "event_id": u["id"],
        "ts_utc": u["ts_utc"],
        "upn": u["upn"],
        "ip": ip,
        "country_code": g.get("country_code"),
        "asn": g.get("asn"),
        "as_name": g.get("as_name"),
        "os": _named(dev, "OS"),
        "browser": _named(dev, "BrowserType"),
        "user_agent": _named(ext, "UserAgent"),
        "app": _s(audit.get("ApplicationId")),
        "client_app": None,
        "interactive": None,  # l'UAL ne dit pas si la connexion est interactive
        "success": operations[u["operation"]],
        "error_code": error_number,
        "auth_detail": "; ".join(auth_parts) or None,
        "ca_status": None,
        "session_id": session_id,
        "session_key": session_key(session_id, ip, u["ts_utc"]),
        "source": "ual",
        "raw_ref": raw_ref,
        # Égalité du vote de la géolocalisation en ligne (« DE / FR ») : pays ou ASN alors absent.
        "country_tie": g.get("country_tie"),
        "asn_tie": g.get("asn_tie"),
        "resource": None,  # l'UAL ne nomme pas la ressource
        "device_name": None,  # pas de nom de poste dans les DeviceProperties réelles
        "device_id": "",
        # L'UAL n'a aucun de ces champs : règles non évaluées (losses.rules_lines).
        **dict.fromkeys(("auth_protocol", "transfer_method", "risk_types", "mfa_declined", "mfa_no_answer", "mfa_passed", "token_id")),
        "app_id": (_s(audit.get("ApplicationId")) or "").lower() or None,
        "app_owner": None,
        "user_id": next(iter(sorted(ual_keys(audit)[0])), None),
        "correlation_id": correlation_id(audit),
    }
