"""Investigation du compte : persistance, actions d'administration, propagation.

Quatre sections, calculées à la lecture à partir de raw/ et de case.duckdb :

- Persistance : l'état du compte relevé à chaque collecte (règles de boîte,
  transfert, permissions de boîte, méthodes MFA, appareils, consentements), plus
  l'historique des opérations de persistance (ual_persistence, audit Entra).
- Actions admin : l'audit Entra fait par le compte, les opérations
  d'administration de ual_persistence, et ses rôles d'annuaire actuels.
- Propagation : l'activité déjà extraite (envois, partages, MailItemsAccessed
  sur une autre boîte que la sienne).
- Sécurité du compte : mots de passe, méthodes MFA, sessions, appareils et état
  du compte, une ligne par action (security.py).

État : chaque collecte écrit une photo (un run de raw/<source>/). Les photos
sont comparées ici, sans rien stocker de plus : un élément est « présent »,
« nouveau » (absent de la photo précédente) ou « absent depuis » (une
disparition entre deux collectes est une preuve). La clé d'un élément est
stable d'une collecte à l'autre, pour que le verdict de l'analyste survive.

Pré-marquage : règles rules/account/*.yaml, à types fermés. Il est recalculé à
chaque lecture, comme l'attribution de l'activité : mfa_added_during_compromise
dépend des plages, donc des verdicts de sessions, qui changent sans
reconstruction de la base. Pré-marquer n'est pas conclure : l'analyste donne un
verdict par élément (table account_verdicts).
"""

from __future__ import annotations

import json
import re
import unicodedata
from collections.abc import Iterable
from dataclasses import dataclass
from functools import cached_property
from pathlib import Path

import duckdb
import yaml

from . import activity, audit_changes, correlation, db, identity, ipinfo, license_changes, security, tenant_search
from . import sources as sources_mod
from .anonymize import DESCRIPTION, DEVICE, PERSON, PHONE, field_pieces, recipient_parts, rule_field
from .activity_parsers import Recipient, RuleUpdate, consent_grant, other_addresses, rule_update, rule_value, same_command, target_value
from .activity_parsers import detail as op_detail
from .details import of as detail_parts
from .details import Dated, Detail, Part, Value, date_places, dated, dated_join, join, labelled, when
from .case import Case, ToolFileError
from .collect import DATA_STATUSES, ON_DEMAND
from .config import Config
from .license_names import gid, license_name, plan_name
from .normalize import ual_record, ual_session_id
from .raw_records import RawRecords, UnreadableRawFile, note_unreadable, noting_unreadable, read_json, tolerant_records
from .timeutil import iso_or_none, parse_utc, run_iso

RULES_DIR = Path(__file__).parent / "rules" / "account"
SECTIONS = ("persistance", "admin", "propagation", "securite")
NO_ACTIVITY = "aucune activité extraite : cocher les sessions malveillantes, puis extraire l'activité"
EMAIL_RE = re.compile(r"[A-Za-z0-9._%+'-]+@(?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,}")

# Catégories affichées dans la première colonne.
CATEGORIES = {
    "rule": "règle de boîte", "forwarding": "transfert", "mailbox_permission": "permission de boîte",
    "mfa": "méthode MFA", "device": "appareil", "oauth_grant": "consentement",
    "app_role": "rôle d'application", "role": "rôle d'annuaire",
    "ual": "historique UAL", "entra_audit": "audit Entra", "activity": "activité extraite",
}


class RuleError(Exception):
    pass


# --- Règles de pré-marquage ------------------------------------------------------

RULE_TYPES = {
    "inbox_rule_bec": ("folders", "keywords", "folder_fields", "delete_fields", "condition_fields"),
    "external_forwarding": ("rule_fields", "mailbox_fields"),
    "mfa_in_malicious_range": (),
    "security_action": (),
    "audit_change": ("settings",),
    "rule_deleted": (),
    "deceptive_name": ("rule_fields",),
    "oauth_permissions": ("permissions",),
    "mailbox_full_access": ("rights", "excluded_principals"),
    "unverified_foreign_app": ("excluded_owner_tenants",),
}


def load_rules(rules_dir: Path = RULES_DIR) -> list[dict]:
    """Règles du compte. Type inconnu ou paramètre qui n'est pas une liste de textes : RuleError."""
    rules = []
    for path in sorted(Path(rules_dir).glob("*.yaml")):
        with open(path, encoding="utf-8") as fh:
            rule = yaml.safe_load(fh)
        kind = rule.get("type")
        if kind not in RULE_TYPES:
            raise RuleError(f"{path.name} : type inconnu {kind!r}")
        for key in RULE_TYPES[kind]:
            value = rule.get(key)
            if not isinstance(value, list) or not all(isinstance(v, str) for v in value):
                raise RuleError(f"{path.name} : {key} doit être une liste de textes")
        rules.append(rule)
    return rules


def fold(text) -> str:
    """Texte sans casse ni accents, pour les comparaisons des règles."""
    decomposed = unicodedata.normalize("NFKD", str(text))
    return "".join(c for c in decomposed if not unicodedata.combining(c)).casefold()


def _values(value) -> list[str]:
    if value in (None, ""):
        return []
    if isinstance(value, list):
        return [str(v) for v in value if v not in (None, "")]
    return [str(value)]


def _truthy(value) -> bool:
    return value is True or (isinstance(value, str) and value.strip().lower() == "true")


EVENT_KINDS = ("ual", "activity", "entra_audit")


@dataclass(frozen=True)
class Evidence:
    """Ce que les deux journaux disent ensemble des événements d'Entra. twins : {clé: le même événement dans l'autre journal} ; ips : {clé: IP de
    l'action}, la même dans toutes les pages."""
    twins: dict[str, dict]
    ips: dict[str, str | None]


@dataclass
class Context:
    """Ce dont les règles ont besoin : domaine du compte, plages malveillantes, et le
    tenant lu dans la dernière photo réussie de tenant_domains (None : non lu).
    attribution : la règle d'activity, pour la colonne du même nom (None : non calculée). case : dossier où lire ce que les deux journaux disent
    ensemble (evidence)."""
    upn: str
    ranges: list[activity.Range]
    verified_domains: list[str] | None = None
    tenant_id: str | None = None
    # « fichier illisible, <page> (motif) » quand la page qui donne les deux ne se lit pas (domains_lost).
    domains_lost: str | None = None
    attribution: activity.Attribution | None = None
    owner: identity.Identity | None = None
    case: Case | None = None

    @cached_property
    def evidence(self) -> Evidence:
        """Lue seulement quand un événement d'Entra le demande."""
        return evidence_of(self.case) if self.case is not None else Evidence({}, {})

    @property
    def who(self) -> identity.Identity:
        """Le compte enquêté ; de lui, un contexte sans dossier ne connaît que l'adresse."""
        return self.owner or identity.Identity(self.upn)

    def judged(self, item: dict) -> tuple[int | str | None, str | None]:
        """(plage, ou mention hors des plages ; attribution) d'un événement, d'après ses enregistrements et son IP. Un élément d'état daté n'a que
        son heure."""
        ts, record = item.get("ts_utc"), item.get("record") or {}
        if self.attribution is None:
            return self.range_of(ts), None
        if item.get("kind") not in EVENT_KINDS:
            return self.attribution.place(ts), self.attribution.of(ts)
        by_entra, ip, twin = item["kind"] == "entra_audit", item.get("ip"), {}
        if by_entra or correlation.entra_workload(record):
            key = item.get("item_key")
            twin, ip = (self.evidence.twins.get(key) or {}).get("record") or {}, self.evidence.ips.get(key, ip)
        named = self.attribution.named(ts, *((record, twin) if by_entra else (twin, record)))
        return self.attribution.place(ts, named), self.attribution.of(ts, ip, named)

    def attribution_of(self, item: dict) -> str | None:
        return self.judged(item)[1]

    def place_of(self, item: dict) -> int | str | None:
        return self.judged(item)[0]

    def range_text(self, item: dict) -> str | None:
        """Colonne « Plage » de 4 Compte et de 4 Exfiltration."""
        if not item.get("ts_utc"):
            return None
        place = self.place_of(item)
        return "hors plage malveillante" if place is None else place if isinstance(place, str) else f"plage malveillante {place}"

    @property
    def domain(self) -> str:
        return self.upn.rpartition("@")[2].lower()

    def range_of(self, ts: str | None) -> int | None:
        if not ts:
            return None
        t = parse_utc(ts)
        return next((r.range_id for r in self.ranges if r.start <= t <= r.end), None)


def _bec(rule: dict, fields: dict, ctx: Context) -> list[str]:
    reasons = []
    for name in rule["folder_fields"]:
        for value in _values(fields.get(name)):
            hit = next((f for f in rule["folders"] if fold(f) in fold(value)), None)
            if hit:
                reasons.append(f"déplace vers « {value} »")
    for name in rule["delete_fields"]:
        if _truthy(fields.get(name)):
            reasons.append(f"supprime le message ({name})")
    for name in rule["condition_fields"]:
        for value in _values(fields.get(name)):
            hit = next((k for k in rule["keywords"] if fold(k) in fold(value)), None)
            if hit:
                reasons.append(f"condition {name} contient « {hit} »")
    return reasons


def _addressees(value: str) -> list[Recipient]:
    """Destinataires d'un champ de règle : de « "nom" [SMTP:adresse] », l'adresse seule compte, et le nom quand il en contient une autre ; de toute
    autre forme, chaque adresse du texte."""
    out = []
    for piece in field_pieces(PERSON, value)[::2]:
        name, address = recipient_parts(piece)
        if address:
            out.append(Recipient(address, name if name and other_addresses(name, address) else None))
        else:
            out += [Recipient(a) for a in EMAIL_RE.findall(piece)]
    return out


def _external(addresses: list[str], ctx: Context) -> list[str]:
    """Adresses dont le domaine n'est égal à aucun domaine vérifié du tenant.

    Sans domaines lus, comparaison avec le domaine de l'UPN, et la raison le dit.
    """
    internal = {d.lower() for d in ctx.verified_domains} if ctx.verified_domains else {ctx.domain}
    out = []
    for value in addresses:
        for address in EMAIL_RE.findall(value):
            domain = address.rpartition("@")[2].lower()
            if domain in internal:
                continue
            if ctx.verified_domains:
                out.append(f"transfert vers {address} (domaine {domain}, absent des domaines vérifiés du tenant)")
            else:
                out.append(f"transfert vers {address} (domaine {domain}, compte en {ctx.domain} ; "
                           f"domaines du tenant{f' : {ctx.domains_lost}' if ctx.domains_lost else ' non lus'})")
    return out


FORWARD_ACTION = "Forward"
FORWARD_NOT_READ = "transfert, destinataire non lu"


def _rule_actions_forwarding(value, ctx: Context) -> list[str]:
    """RuleActions d'un UpdateInboxRules (chaîne JSON) : transfert si une action a ActionType
    « Forward », comparé exactement. Adresses : celles des seules actions Forward, chacune mise
    en texte, jugées par _external ; aucune adresse lisible : FORWARD_NOT_READ. Une action
    Redirect n'est jamais fouillée. JSON invalide : rien."""
    if not isinstance(value, str):
        return []
    try:
        data = json.loads(value)
    except ValueError:
        return []
    actions = data if isinstance(data, list) else [data]
    forwards = [json.dumps(a, ensure_ascii=False) for a in actions
                if isinstance(a, dict) and a.get("ActionType") == FORWARD_ACTION]
    if not forwards:
        return []
    if not any(EMAIL_RE.findall(text) for text in forwards):
        return [FORWARD_NOT_READ]
    return _external(forwards, ctx)


def _updated_rule(item: dict) -> RuleUpdate:
    return rule_update(item.get("record") or {})


def _forwarded_by(update: RuleUpdate, ctx: Context) -> list[str]:
    """Transfert d'une règle créée dans Outlook, sous l'une ou l'autre forme."""
    if not update.server:
        return _rule_actions_forwarding(update.actions, ctx)
    if not update.forwards:
        return []
    told = [r.address for r in update.to if EMAIL_RE.findall(r.address)]
    return _external(told, ctx) if told else [FORWARD_NOT_READ]


def _misleading(to: Iterable[Recipient], ctx: Context) -> list[str]:
    """Nom affiché qui est une autre adresse que la vraie, sauf si les deux sont au compte."""
    mine = ctx.who.addresses
    out = [f"nom affiché : {shown}, vraie adresse : {r.address}" for r in to for shown in r.misleading
           if not {shown.casefold(), r.address.casefold()} <= mine]
    return list(dict.fromkeys(out))


def _foreign_app(rule: dict, item: dict, ctx: Context) -> list[str]:
    """Éditeur non vérifié et tenant propriétaire autre que celui du client.

    Fiche non lue, éditeur ou propriétaire inconnu : pas de marquage, un échec de
    lecture n'est pas un signal. Tenant du client non lu : « autre » réputé vrai.
    """
    app = item.get("client_app") or {}
    owner = app.get("owner_tenant")
    if app.get("verified") is not False or not owner:
        return []
    if owner.lower() in {t.lower() for t in rule["excluded_owner_tenants"]}:
        return []
    if ctx.tenant_id is None:
        unread = f"tenant du client : {ctx.domains_lost}" if ctx.domains_lost else "tenant non lu"
        return [f"éditeur non vérifié ; tenant propriétaire {owner}, {unread} (réputé autre)"]
    if owner.lower() == ctx.tenant_id.lower():
        return []
    return [f"éditeur non vérifié ; application d'un autre tenant ({owner})"]


def _suspicious(item: dict, ctx: Context) -> list[str]:
    """Pourquoi une action sur la sécurité du compte est signalée ; l'IP est celle de l'action, que son
    événement principal n'a pas toujours."""
    ip, n = item.get("deed_ip", item.get("ip")), ctx.range_of(item.get("ts_utc"))
    ip = (ipinfo.normalize_ip(ip) or ip) if ip else None
    attacker = bool(ip) and ctx.attribution is not None and ip in ctx.attribution.attacker_ips
    reasons = ["depuis une IP de l'attaquant"] if attacker else []
    if n is not None and (attacker or not ip or not security.by_someone_else(item, ctx.who)):
        reasons.append(f"pendant la plage malveillante {n}")
    return reasons


def _circumstances(item: dict, ctx: Context) -> list[str]:
    """IP de l'attaquant et plage malveillante, quel que soit l'auteur."""
    ip, n = item.get("ip"), ctx.range_of(item.get("ts_utc"))
    ip = (ipinfo.normalize_ip(ip) or ip) if ip else None
    attacker = bool(ip) and ctx.attribution is not None and ip in ctx.attribution.attacker_ips
    return [*(["depuis une IP de l'attaquant"] if attacker else []), *([f"pendant la plage malveillante {n}"] if n is not None else [])]


def _permission_hits(rule: dict, permissions: list[str]) -> list[str]:
    wanted = {p.lower(): p for p in rule["permissions"]}
    found = sorted({wanted[p.lower()] for p in permissions if p.lower() in wanted})
    return [f"permissions : {', '.join(found)}"] if found else []


def _tokens(text: str) -> list[str]:
    return re.findall(r"[A-Za-z0-9_.-]+", text or "")


# Permissions d'un consentement lu dans l'audit Entra : entières dans
# les fichiers ; coupées à l'écran et dans les copies, avec cette mention ; le filtre lit detail_full.
CONSENT_ACTIVITIES = ("Consent to application", "Add delegated permission grant")
PERMISSIONS_MAX = 200
PERMISSIONS_CUT = " … (liste coupée : la ligne dépliée donne la liste entière)"


def consent_values(rec: dict) -> list[str]:
    """Nouvelles valeurs des propriétés modifiées d'un consentement ; vide pour une autre activité."""
    if rec.get("activityDisplayName") not in CONSENT_ACTIVITIES:
        return []
    return [str(m.get("newValue")) for t in rec.get("targetResources") or []
            for m in t.get("modifiedProperties") or [] if m.get("newValue")]


def consent_text(rec: dict) -> str | None:
    """Les mêmes, jointes, pour les pré-marquages ; None sans valeur."""
    return " ".join(consent_values(rec)) or None


def _cut(text: str) -> str:
    """Texte coupé après le dernier mot entier qui tient dans PERMISSIONS_MAX (le premier, s'il est plus long)."""
    if len(text) <= PERMISSIONS_MAX:
        return text
    end = text.rfind(" ", 0, PERMISSIONS_MAX + 1)
    end = end if end > 0 else text.find(" ")
    return text if end < 0 else text[:end]


def cut_permissions(whole: str) -> str:
    """Liste de permissions telle que l'écran la montre : coupée avec sa mention, ou entière."""
    shown = _cut(whole)
    return whole if shown == whole else shown + PERMISSIONS_CUT


def whole_permissions(detail: str | None) -> str:
    """Détail avec la liste entière des permissions d'un consentement : rien ne se déplie dans un PDF
   ."""
    text = str(detail or "")
    for part in detail_parts(detail):
        if part.label == "Permissions" and part.value:
            text = text.replace(cut_permissions(part.value), part.value)
    return text


def permissions_parts(values: list[str]) -> tuple[Detail, Detail | None]:
    """(part affichée, part entière ou None si rien n'est coupé) des permissions d'un consentement : les noms
    seuls, sinon le texte de Microsoft tel quel. La part affichée
    porte la liste entière comme valeur de champ : les fichiers la lisent ; son texte est coupé avec la mention.
    Le consentement pour tous les utilisateurs est dit à l'écran ; sa valeur, « non » compris, va aux fichiers."""
    names, everyone = consent_grant(values)
    raw = " ".join(names or values)
    whole = Value(re.sub(r"\r\n|\r|\n", " ", raw), raw)
    parts = [Part("Permissions", whole)]
    if everyone is not None:
        parts.append(Part("Pour tous les utilisateurs", Value("oui", "true") if everyone else Value("non", "false")))
    head = "permissions (pour tous les utilisateurs) : " if everyone else "permissions : "
    shown = cut_permissions(whole)
    return Detail(head + shown, parts), None if shown == whole else Detail(head + whole, parts)


def _excluded(rule: dict, principal: str | None, ctx: Context) -> bool:
    p = (principal or "").strip().lower()
    return not p or ctx.who.is_account(p) or p in {e.lower() for e in rule["excluded_principals"]}


def flags_for(item: dict, rules: list[dict], ctx: Context) -> list[tuple[str, str]]:
    """(rule_id, raison) des règles qui se déclenchent sur un élément d'état ou d'historique."""
    out = []
    kind, rec = item["kind"], item.get("record") or {}
    op = same_command(item.get("operation_name"))
    params = item.get("parameters") or {}
    for rule in rules:
        rtype, reasons = rule["type"], []
        if rtype == "inbox_rule_bec":
            if kind == "rule":
                reasons = _bec(rule, rec, ctx)
            elif op in ("new-inboxrule", "set-inboxrule"):
                reasons = _bec(rule, params, ctx)
            elif op == "updateinboxrules":
                # Actions et condition en texte libre : dossiers et mots-clés seulement.
                u = _updated_rule(item)
                searched = u.condition_field if u.server else "SubjectContainsWords"
                fields = {"MoveToFolder": u.actions, searched: list(u.words) if u.server else u.condition}
                reasons = _bec(dict(rule, delete_fields=[], folder_fields=["MoveToFolder"], condition_fields=[searched]), fields, ctx)
        elif rtype == "external_forwarding":
            if kind == "rule":
                reasons = _external([r.address for f in rule["rule_fields"] for v in _values(rec.get(f)) for r in _addressees(v)], ctx)
            elif kind == "forwarding" and item.get("forwarding_field") in rule["mailbox_fields"]:
                reasons = _external(_values(item.get("address")), ctx)
            elif op in ("new-inboxrule", "set-inboxrule"):
                reasons = _external([r.address for f in rule["rule_fields"] for v in _values(params.get(f)) for r in _addressees(v)], ctx)
            elif op == "set-mailbox":
                reasons = _external([v for f in rule["mailbox_fields"] for v in _values(params.get(f))], ctx)
            elif op == "updateinboxrules":
                reasons = _forwarded_by(_updated_rule(item), ctx)
        elif rtype == "mfa_in_malicious_range":
            if item.get("mfa_registration"):
                reasons = [] if item.get("attached") else _suspicious(item, ctx)
            elif kind == "mfa":
                n = ctx.range_of(item.get("ts_utc"))
                if n is not None:
                    reasons = [dated("ajoutée le ", when(item["ts_utc"]), f", dans la plage malveillante {n}")]
        elif rtype == "security_action":
            if "deed_ip" in item and not item.get("mfa_registration"):  # l'ajout d'une méthode a déjà sa règle
                reasons = _suspicious(item, ctx)
        elif rtype == "audit_change":  # quels que soient l'auteur, l'IP et l'heure
            wanted = {label for setting, label in item.get("audit_cuts") or [] if setting in rule["settings"]}
            if wanted:
                reasons = [*sorted(wanted), *_circumstances(item, ctx)]
        elif rtype == "rule_deleted":
            if kind == "ual" and tenant_search.about(op) == "rule":
                reasons = _circumstances(item, ctx)
        elif rtype == "deceptive_name":
            if kind == "rule" or op in ("new-inboxrule", "set-inboxrule"):
                said = rec if kind == "rule" else params
                reasons = _misleading([r for f in rule["rule_fields"] for v in _values(said.get(f)) for r in _addressees(v)], ctx)
            elif op == "updateinboxrules":
                reasons = _misleading(_updated_rule(item).to, ctx)
        elif rtype == "oauth_permissions":
            if kind in ("oauth_grant", "app_role"):
                reasons = _permission_hits(rule, item.get("permissions") or [])
            elif item.get("consent_text"):
                reasons = _permission_hits(rule, _tokens(item["consent_text"]))
        elif rtype == "unverified_foreign_app":
            if kind == "oauth_grant":  # ni l'historique, ni les attributions de rôles d'application
                reasons = _foreign_app(rule, item, ctx)
        elif rtype == "mailbox_full_access":
            rights = {r.lower() for r in rule["rights"]}
            if kind == "mailbox_permission" and rec.get("Kind") == "MailboxPermission":
                granted = {r.lower() for r in _values(rec.get("AccessRights"))}
                explicit = rec.get("IsInherited") is False and not _truthy(rec.get("Deny"))
                if granted & rights and explicit and not _excluded(rule, rec.get("User"), ctx):
                    reasons = [f"{', '.join(sorted(_values(rec.get('AccessRights'))))} explicite pour {rec.get('User')}"]
            elif op == "add-mailboxpermission":
                granted = {r.strip().lower() for v in _values(params.get("AccessRights")) for r in v.split(",")}
                if granted & rights and not _excluded(rule, params.get("User"), ctx):
                    reasons = [f"{params.get('AccessRights')} accordé à {params.get('User')}"]
        out += [(rule["id"], r) for r in reasons]
    return out


# --- Photos de l'état ------------------------------------------------------------

def _photos(case: Case, source_id: str, partial: dict[str, list[UnreadableRawFile]] | None = None
            ) -> list[tuple[str, list[tuple[dict, str, str]]]]:
    """Runs d'une source, triés, avec leurs pages : [(run, [(page JSON, chemin, url)])].

    Le dernier run est écarté si collection.json dit que la source y a échoué, et toute lecture coupée :
    une photo incomplète ferait croire à des disparitions. Une page illisible est laissée de côté et
    relevée ; partial reçoit, par run, ses pages illisibles : cette photo n'est comparée à aucune.
    """
    by_run: dict[str, list[tuple[dict, str, str]]] = {}
    counted = set(case.pages(source_id))
    for f in case.read_manifest()["files"]:
        if f["path"] in counted:
            run = f["path"].split("/")[2]
            pages = by_run.setdefault(run, [])
            try:
                pages.append((read_json(case, f["path"]), f["path"], f.get("url") or ""))
            except UnreadableRawFile as exc:
                note_unreadable(exc)
                if partial is not None:
                    partial.setdefault(run, []).append(exc)
    entry = next((e for e in (case.read_collection() or {}).get("sources", []) if e["source_id"] == source_id), None)
    if entry and entry.get("run") in by_run and entry["status"] not in DATA_STATUSES:
        del by_run[entry["run"]]
    return [(run, sorted(by_run[run], key=lambda x: x[1])) for run in sorted(by_run)]


def _records(pages, url_part: str | None = None):
    """(enregistrement, raw_ref) des pages dont l'URL contient url_part."""
    for data, rel, url in pages:
        if url_part and url_part.lower() not in url.lower():
            continue
        items = data.get("value", data.get("records", [])) if isinstance(data, dict) else data
        for i, rec in enumerate(items or []):
            if isinstance(rec, dict):
                yield rec, f"{rel}#{i}", url


def _objects(pages, url_part: str):
    """Objets uniques (réponse GET d'un seul objet) des pages dont l'URL contient url_part."""
    for data, _, url in pages:
        if url_part.lower() in url.lower() and isinstance(data, dict) and "value" not in data:
            yield data


def _mfa_items(pages, upn: str) -> dict[str, dict]:
    out = {}
    for rec, ref, _ in _records(pages):
        kind = (rec.get("@odata.type") or "").rpartition(".")[2].replace("AuthenticationMethod", "") or None
        name, label = next(((k, str(rec[k])) for k in ("displayName", "phoneNumber", "emailAddress", "model", "deviceTag") if rec.get(k)), (None, None))
        # Le nom d'un appareil, même d'un seul mot (« Marie »), et un numéro sont masqués dans une copie comme dans « Sécurité du compte »
        #.
        if kind_of := {"displayName": DEVICE, "phoneNumber": PHONE}.get(name):
            label = Detail(label, [Part(None, Value(label, kind=kind_of, words=(label,), inline=True))])
        out[f"mfa:{rec.get('id')}"] = {
            "kind": "mfa", "record": rec, "raw_ref": ref, "ts_utc": iso_or_none(rec.get("createdDateTime")),
            "operation": f"méthode {kind or 'inconnue'}",
            "detail": join("; ", (label, labelled(f"type {rec['phoneType']}", "Type", rec["phoneType"])
                                  if rec.get("phoneType") else None))}
    return out


def _device_items(pages, upn: str) -> dict[str, dict]:
    out: dict[str, dict] = {}
    for rel in ("registeredDevices", "ownedDevices"):
        for rec, ref, _ in _records(pages, f"/{rel}"):
            item = out.setdefault(f"device:{rec.get('id')}", {
                "kind": "device", "record": rec, "raw_ref": ref, "relations": [],
                "ts_utc": iso_or_none(rec.get("registrationDateTime")),
                "operation": f"appareil {rec.get('displayName') or ''}".strip()})
            item["relations"].append("enregistré" if rel == "registeredDevices" else "possédé")
    for item in out.values():
        rec = item["record"]
        parts = [", ".join(item.pop("relations")), rec.get("operatingSystem"), rec.get("operatingSystemVersion"),
                 labelled(f"trustType {rec['trustType']}", "TrustType", rec["trustType"]) if rec.get("trustType") else None]
        item["detail"] = join("; ", parts)
    return out


def _client_app(sp: dict | None) -> dict:
    """Éditeur et tenant propriétaire lus dans la fiche du service principal client.

    None quand la fiche manque ou ne dit rien : on ne devine ni un éditeur, ni un tenant.
    """
    if sp is None:
        return {"read": False, "verified": None, "publisher": None, "owner_tenant": None}
    verified, publisher = None, None
    if "verifiedPublisher" in sp:
        vp = sp.get("verifiedPublisher") or {}
        verified = bool(vp.get("verifiedPublisherId"))
        publisher = vp.get("displayName") if verified else None
    return {"read": True, "verified": verified, "publisher": publisher,
            "owner_tenant": sp.get("appOwnerOrganizationId") or None}


def _client_detail(app: dict, ctx: Context) -> Detail:
    """« éditeur : … ; propriétaire : … » d'un consentement, selon le tenant du client."""
    if app["verified"] is True:
        publisher = f"vérifié ({app['publisher'] or 'non disponible'})"
    else:
        publisher = "non vérifié" if app["verified"] is False else "non disponible"
    owner = app["owner_tenant"]
    if not owner:
        whose = "non disponible"
    elif ctx.tenant_id is None:
        whose = ctx.domains_lost or "tenant non lu"
    elif owner.lower() == ctx.tenant_id.lower():
        whose = "application du tenant"
    else:
        whose = f"application d'un autre tenant ({owner})"
    return join(" ; ", (labelled(f"éditeur : {publisher}", "Éditeur", publisher),
                        labelled(f"propriétaire : {whose}", "Propriétaire", whose)))


def _oauth_items(pages, upn: str) -> dict[str, dict]:
    sps = {o.get("id"): o for o in _objects(pages, "/servicePrincipals/")}
    out = {}
    for rec, ref, _ in _records(pages, "/oauth2PermissionGrants"):
        scopes = (rec.get("scope") or "").split()
        granted = " ".join(scopes) or "aucune"
        sp = sps.get(rec.get("clientId"))
        client = (sp or {}).get("displayName") or rec.get("clientId")
        # Le détail est complété par view(), qui connaît le tenant du client.
        out[f"grant:{rec.get('id')}"] = {
            "kind": "oauth_grant", "record": rec, "raw_ref": ref, "ts_utc": None, "permissions": scopes,
            "client_app": _client_app(sp), "operation": f"consentement {client}",
            "detail": join(" ; ", (str(rec.get("consentType")),
                                   labelled(f"permissions : {granted}", "Permissions", granted)))}
    for rec, ref, _ in _records(pages, "/appRoleAssignments"):
        sp = sps.get(rec.get("resourceId")) or {}
        role = next((r for r in sp.get("appRoles") or [] if r.get("id") == rec.get("appRoleId")), None)
        value = (role or {}).get("value")
        out[f"approle:{rec.get('id')}"] = {
            "kind": "app_role", "record": rec, "raw_ref": ref, "ts_utc": iso_or_none(rec.get("createdDateTime")),
            "permissions": [value] if value else [],
            "operation": f"rôle d'application sur {rec.get('resourceDisplayName') or rec.get('resourceId')}",
            "detail": join(" ; ", (
                labelled(f"rôle {value or rec.get('appRoleId')}", "Rôle", value or rec.get("appRoleId")),
                labelled(f"principal {rec.get('principalDisplayName')}", "Principal", rec.get("principalDisplayName"))))}
    return out


def _role_items(pages, upn: str) -> dict[str, dict]:
    names = {o.get("id"): o.get("displayName") for o in _objects(pages, "/roleDefinitions/")}
    out = {}
    for rec, ref, _ in _records(pages, "/roleAssignments"):
        name = names.get(rec.get("roleDefinitionId"))
        out[f"role:{rec.get('id')}"] = {
            "kind": "role", "record": rec, "raw_ref": ref, "ts_utc": None,
            "operation": f"rôle {name or rec.get('roleDefinitionId')}",
            "detail": labelled(f"portée {rec.get('directoryScopeId')}", "Portée", rec.get("directoryScopeId"))}
    return out


def _description(rec: dict) -> Detail | None:
    """Résumé d'une règle par Microsoft, à la place de champs que l'outil ne montre pas : il cite leurs noms."""
    text = rec.get("Description")
    if not isinstance(text, str) or not text:
        return None
    cited = tuple((kind, _values(v)) for k, v in rec.items() if (kind := rule_field(k)) and _values(v))
    return Detail(text, [Part(None, Value(text, kind=DESCRIPTION, words=cited))])


def _rule_items(pages, upn: str) -> dict[str, dict]:
    out = {}
    for rec, ref, _ in _records(pages):
        ident = rec.get("RuleIdentity") or rec.get("Identity")
        def listed(k):
            values = _values(rec[k])
            kind = rule_field(k)
            text = Value(", ".join(values), kind=kind, words=field_pieces(kind, values) if kind else ())
            return labelled(f"{k} : {text}", k, text)

        actions = [listed(k) for k in ("MoveToFolder", "ForwardTo", "RedirectTo", "ForwardAsAttachmentTo")
                   if _values(rec.get(k))]
        actions += [labelled(k, k, Value("oui", "true")) for k in ("DeleteMessage", "SoftDeleteMessage", "MarkAsRead")
                    if _truthy(rec.get(k))]  # CSV outil : la valeur de Microsoft
        conditions = [listed(k) for k in rec if k.endswith("ContainsWords") and _values(rec.get(k))]
        state = "" if rec.get("Enabled") is not False else " (désactivée)"
        out[f"rule:{upn.lower()}:{ident}"] = {
            "kind": "rule", "record": rec, "raw_ref": ref, "ts_utc": None,
            "operation": f"règle « {rec.get('Name')} »{state}",
            "detail": join("; ", conditions + actions) or _description(rec)}
    return out


def _forwarding_items(pages, upn: str) -> dict[str, dict]:
    out = {}
    for rec, ref, _ in _records(pages):
        keep = "conservé dans la boîte" if _truthy(rec.get("DeliverToMailboxAndForward")) else "non conservé dans la boîte"
        for field_name, label in (("ForwardingSmtpAddress", "smtp"), ("ForwardingAddress", "interne")):
            address = rec.get(field_name)
            if address:
                out[f"fwd:{field_name}:{address.lower()}"] = {
                    "kind": "forwarding", "record": rec, "raw_ref": ref, "ts_utc": None,
                    "forwarding_field": field_name, "address": address,
                    "operation": f"transfert {label}", "detail": join(" ; ", (
                        Detail(address, [Part(None, rule_value(field_name, address))]), keep))}
    return out


def _permission_items(pages, upn: str) -> dict[str, dict]:
    out = {}
    for rec, ref, _ in _records(pages):
        who = rec.get("User") or rec.get("Trustee")
        rights = sorted(_values(rec.get("AccessRights")))
        flags = [x for x, on in (("hérité", rec.get("IsInherited")), ("refusé", _truthy(rec.get("Deny")))) if on]
        out[f"perm:{rec.get('Kind')}:{(who or '').lower()}:{'+'.join(rights)}"] = {
            "kind": "mailbox_permission", "record": rec, "raw_ref": ref, "ts_utc": None,
            "operation": f"{rec.get('Kind')} {', '.join(rights)}",
            "detail": Detail(f"pour {who}" + (f" ({', '.join(flags)})" if flags else ""),
                             [Part("Pour", str(who))] + ([Part(None, ", ".join(flags))] if flags else []))}
    return out


STATE_SOURCES = {
    "mailbox_rules": _rule_items, "mailbox_forwarding": _forwarding_items, "mailbox_permissions": _permission_items,
    "account_mfa": _mfa_items, "account_devices": _device_items, "account_oauth": _oauth_items,
    "account_roles": _role_items,
}


NOT_COMPARABLE = "présent (comparaison impossible)"  # une des deux dernières photos est lue en partie


def state_items(case: Case, source_id: str) -> list[dict]:
    """Éléments de toutes les photos d'une source, avec leur comparaison (colonne photo)."""
    upn = case.info.upn
    partial: dict[str, list[UnreadableRawFile]] = {}
    photos = [(run, STATE_SOURCES[source_id](pages, upn)) for run, pages in _photos(case, source_id, partial)]
    if not photos:
        return []
    latest_run, latest = photos[-1]
    # Une photo lue en partie n'est comparée à aucune autre : rien de « nouveau » ni d'« absent depuis ».
    comparable = len(photos) > 1 and latest_run not in partial and photos[-2][0] not in partial
    previous = photos[-2][1] if comparable else None
    present = "présent" if comparable or len(photos) < 2 else NOT_COMPARABLE
    keys = list(latest) + [k for _, items in reversed(photos[:-1]) for k in items if k not in latest]
    out, done = [], set()
    for key in keys:
        if key in done:
            continue
        done.add(key)
        if key in latest:
            item = latest[key]
            photo = "nouveau" if previous is not None and key not in previous else present
        else:
            seen = max(i for i, (_, items) in enumerate(photos) if key in items)
            item = photos[seen][1][key]
            if photos[seen + 1][0] in partial or photos[seen][0] in partial:
                photo = dated("vu le ", when(run_iso(photos[seen][0])))  # photo suivante incomplète : rien n'est dit absent
            else:
                photo = dated("absent depuis le ", when(run_iso(photos[seen + 1][0])), " (vu le ",
                              when(run_iso(photos[seen][0])), ")")
        out.append(dict(item, item_key=key, photo=photo, source_id=source_id))
    return out


# --- Historique ---------------------------------------------------------------------

def _ual_history(case: Case) -> list[dict]:
    """Événements des recherches faites sur demande, tous runs confondus, sans doublon (même Id). sources : celles qui l'ont rendu ; whose :
    à qui est ce que vise une commande de la recherche du tenant ; changes : ce qu'elle change à l'audit."""
    devices = tenant_search.device_operations()
    out, seen, owner, who = [], {}, None, account_of(case)  # owner : lu seulement s'il y a une commande de la recherche du tenant
    for source, rel in ((s, rel) for s in ON_DEMAND for rel in case.pages(s)):
        for i, rec in tolerant_records(case, rel):  # page illisible : relevée pour le bandeau
            u = ual_record(rec)
            key = u["id"] or f"{rel}#{i}"
            if key in seen:
                if source not in seen[key]["sources"]:
                    seen[key]["sources"].append(source)
                continue
            audit = u["audit"] or {}
            item = seen[key] = _ual_item(key, u["ts_utc"], u["operation"], audit, u["client_ip"], u["upn"], f"{rel}#{i}", source)
            if (shown := who.readable(audit)) is not audit:
                item["detail"] = op_detail(u["operation"], shown)
            if tenant_search.about(u["operation"]):
                owner = owner or account_of(case)
                _of_the_tenant(item, owner)
                if u["operation"] in devices:  # chacun des événements d'un même enregistrement nomme l'appareil
                    item["detail"] = join(" ; ", security.device_phrases([security.Event(item)])) or item["detail"]
            _mentioned(item, who.mention(audit, u["upn"]))
            out.append(item)
    return out


def _mentioned(item: dict, mention: str | None) -> None:
    """Mention du compte à la fin du Détail, gardée à part pour qui refait ce Détail."""
    item["mention"], item["detail"] = mention, identity.mentioned(item["detail"], mention)


def _ual_item(key: str, ts: str | None, operation: str | None, audit: dict, ip: str | None, upn: str | None, ref: str, *sources: str) -> dict:
    params = {p.get("Name"): p.get("Value") for p in audit.get("Parameters") or [] if isinstance(p, dict)}
    props = {p.get("Name"): p.get("Value") for p in audit.get("OperationProperties") or [] if isinstance(p, dict)}
    return {"kind": "ual", "item_key": f"event:{key}", "ts_utc": ts, "operation_name": operation, "operation": operation, "parameters": params,
            "operation_properties": props, "detail": op_detail(operation, audit), "ip": ip, "actor": security.unified_actor(audit) or upn,
            "session_id": ual_session_id(audit), "raw_ref": ref, "record": audit, "sources": list(sources)}


def _of_the_tenant(item: dict, owner: tenant_search.Account) -> None:
    """Ce que la recherche du tenant ajoute à une de ses commandes : à qui est ce qu'elle vise, ce qu'elle change à l'audit, et son Détail."""
    operation, audit = item["operation"], item["record"]
    about = tenant_search.about(operation)
    item["whose"] = tenant_search.MINE if about == "tenant" else owner.whose(operation, audit)
    item["changes"] = audit_changes.read(operation, audit)
    if about in ("tenant", "rule") or same_command(operation) == "set-mailboxauditbypassassociation":  # sans parseur : ses paramètres
        item["detail"] = _command_detail(audit)


def audit_found_elsewhere(case: Case, ual: list[dict]) -> list[dict]:
    """Commandes du compte qui changent l'audit et que seule une autre recherche a trouvées : une plage, une session, ou une application, même pas
    jugée malveillante. ual : _ual_history, qui a déjà les autres."""
    seen, owner, out = {e["item_key"] for e in ual}, account_of(case), []
    names = ", ".join(f"'{n}'" for n in audit_changes.operations())
    for table in ("activity_ual", "application_ual"):
        for r in activity._query(case, f"SELECT * FROM {table} WHERE lower(trim(operation)) IN ({names}) ORDER BY ts_utc, id"):
            key, audit = r["id"] or r["raw_ref"], json.loads(r["audit_data"] or "{}")
            if f"event:{key}" in seen or not owner.did(audit, r["upn"]) or not audit_changes.read(r["operation"], audit):
                continue
            item = _ual_item(key, r["ts_utc"], r["operation"], audit, r["client_ip"], r["upn"], r["raw_ref"], "activity")
            _of_the_tenant(item, owner)
            _mentioned(item, owner.mention(audit, r["upn"]))
            seen.add(item["item_key"])
            out.append(item)
    return out


def account_of(case: Case) -> identity.Identity:
    """Ce qui désigne le compte : fiches lues, renommages, connexions et réglages de sa boîte."""
    return identity.of(case)


def audit_history(case: Case, readings: dict) -> tuple[list[audit_changes.Command], list[audit_changes.Period]]:
    """Commandes de « Sécurité du compte » qui changent l'audit, et périodes où il n'enregistrait pas. readings : dernière lecture qui a
    trouvé chaque réglage actif. Une base occupée ne donne pas les siennes, sans erreur : 1 Collecte se lit pendant une tâche."""
    ual = _ual_history(case)
    try:
        ual += audit_found_elsewhere(case, ual)
    except ToolFileError:
        pass
    found = list(audit_commands([e for e in ual if e.get("whose") != tenant_search.OTHER]).values())
    return found, audit_changes.follow(found, readings)


def _command_detail(audit: dict) -> Detail | None:
    target = target_value(audit.get("ObjectId"))
    said = [labelled(f"{name} : {value}", name, value) for name, value in audit_changes.parameters(audit).values() if value not in (None, "")]
    return join(" ; ", [Detail(f"cible : {target}", [Part("Cible", target)]) if target else None, *said])


# --- Effacement des traces -----------------------------------------------------------------------------------

def audit_commands(ual: list[dict]) -> dict[str, audit_changes.Command]:
    """{clé: commande} des événements qui changent l'audit ; celles faites sur la boîte d'un autre n'ont pas de période."""
    return {e["item_key"]: audit_changes.Command(e["item_key"], e["ts_utc"], e["operation"], e["actor"], e["changes"], audit_changes.failed(e["record"]),
                                                 counts=e["whose"] == tenant_search.MINE)
            for e in ual if e.get("changes") and e["ts_utc"]}


def _tampering(ual: list[dict], ctx: Context) -> list[dict]:
    """Lignes de « Sécurité du compte » : une par commande qui change l'audit du tenant ou de la boîte du compte, ou dont la boîte n'est pas
    identifiée. Marque chaque événement de ce qui le fait signaler, pour que son badge soit le même dans toutes les sections."""
    commands = audit_commands(ual)
    audit_changes.follow(list(commands.values()))
    out = []
    for e in (e for e in ual if e["item_key"] in commands):
        c = commands[e["item_key"]]
        failed = audit_changes.FAILED_LABEL if c.failed else ""
        e["audit_cuts"] = [(setting, label + failed) for setting, label in c.cuts]
        if e["whose"] != tenant_search.OTHER:
            out.append({**e, "category": " ; ".join(c.labels) + failed, "detail": _tampering_detail(e, ctx), "linked": [], "method": None, "named_in_timeline": True})
    return out


def _tampering_detail(e: dict, ctx: Context) -> Detail | None:
    scope = "tenant" if tenant_search.about(e["operation"]) == "tenant" else "boîte du compte" if e["whose"] == tenant_search.MINE else None
    pieces: list = [labelled(f"portée : {scope}", "Portée", scope)] if scope else []
    if scope is None:  # ce que Microsoft a écrit, à la place de la boîte
        named = target_value(next((v for v in (e["record"].get("ObjectId"), e["parameters"].get("Identity"), e["record"].get("ModifiedObjectResolvedName")) if v), None))
        pieces.append(Detail(f"boîte non identifiée : {named}", [Part("Boîte non identifiée", named)]) if named else "boîte non identifiée")
    for c in e["changes"]:
        if c.raw is not None:
            pieces.append(labelled(c.raw, "Valeur non lue", c.raw))
        elif c.said:
            pieces.append(labelled(c.said, *c.said.split(" : ", 1)))
        elif c.setting in audit_changes.LISTS and c.actions:
            head, listed = "Retirées de" if c.kind == audit_changes.CUT else "Enregistrées dans", ", ".join(c.actions)
            pieces.append(labelled(f"{head[0].lower()}{head[1:]} {c.setting} : {listed}", f"{head} {c.setting}", listed))
        elif c.kind == audit_changes.RETENTION:
            pieces += [labelled(f"{n} : {v}", n, v) for n, v in audit_changes.parameters(e["record"]).values() if v not in (None, "")]
    if (n := ctx.range_of(e["ts_utc"])) is not None:
        pieces.append(labelled(f"pendant la plage malveillante {n}", "Plage", n))
    return identity.mentioned(join(" ; ", pieces), e.get("mention"))


def license_history(case: Case, entra: list[dict] | None = None) -> list[license_changes.Change]:
    """Changements de licence du compte lus dans l'audit Entra."""
    user = last_page(case, sources_mod.USER_SOURCE)[0] or {}
    today = [lic for lic in user["assignedLicenses"] or [] if isinstance(lic, dict)] if "assignedLicenses" in user else None
    return license_changes.changes(_entra_history(case) if entra is None else entra, tenant_skus(case), account_of(case), today)


def tenant_skus(case: Case) -> list[dict]:
    return [s for s in (last_page(case, "licenses")[0] or {}).get("value") or [] if isinstance(s, dict)]


def _licenses_lost(case: Case, entra: list[dict]) -> list[dict]:
    """Lignes de « Sécurité du compte » : une licence retirée qui arrête un journal. Sans détail de Microsoft, jamais de badge."""
    out, skus = [], tenant_skus(case)
    for c in (c for c in license_history(case, entra) if c.label):
        detail = None
        if c.new is not None:
            old, new = c.names(skus)
            detail = join(" ; ", (labelled(f"avant : {old}", "Licences avant", old), labelled(f"après : {new}", "Licences après", new)))
            c.item["deed_ip"] = c.item["ip"]  # lu par les règles, comme pour les autres actions de la section
        linked = [{"item_key": e["item_key"], "ts_utc": e["ts_utc"], "operation": e["operation"], "actor": e["actor"], "ip": e["ip"],
                   "result": e["record"].get("result"), "raw_ref": e["raw_ref"], "source": e["kind"]} for e in (c.linked,) if e]
        out.append({**c.item, "category": c.label, "detail": identity.mentioned(detail, c.item.get("mention")), "detail_full": None, "linked": linked, "method": None, "named_in_timeline": True})
    return out


def _deleted_rules(ual: list[dict], account: tenant_search.Account) -> None:
    """Règle supprimée : l'enregistrement n'a que son nom ou son identifiant ; sa création dans la même boîte, quand elle est connue, dit son
    contenu."""
    def name(e: dict):
        return _updated_rule(e).name if same_command(e["operation_name"]) == "updateinboxrules" else e["parameters"].get("Name")

    def names(e: dict) -> set[str]:
        said = [str(v) for v in (name(e), e["parameters"].get("Identity")) if v]
        if "\\" in (target := str(e["record"].get("ObjectId") or "")):  # sinon la boîte seule
            said.append(target)
        return {s.rpartition("\\")[2].strip().casefold() for s in said}

    def creates(e: dict) -> bool:
        op = same_command(e["operation_name"])
        return bool(e["ts_utc"]) and (op == "new-inboxrule" or op == "updateinboxrules" and _updated_rule(e).created)

    created = sorted((e for e in ual if creates(e)), key=lambda c: c["ts_utc"], reverse=True)
    for e in (e for e in ual if tenant_search.about(e["operation_name"]) == "rule"):
        mine = names(e)
        source = next((c for c in created if c["ts_utc"] <= (e["ts_utc"] or "") and names(c) & mine and account.same_mailbox(c["record"], e["record"])), None)
        shown = str(e["parameters"].get("Identity") or e["record"].get("ObjectId") or "").rpartition("\\")[2]
        named = name(source or e) or shown
        about = join("", (dated("créée le ", when(source["ts_utc"])), f" ({source['operation_name']})")) if source else "contenu de la règle inconnu"
        e["detail"] = join(" ; ", (labelled(f"règle : {named}", "Règle", named) if named else None, about, e.get("mention")))


def _entra_history(case: Case) -> list[dict]:
    """Audit Entra de toutes ses parties, avec les propriétés modifiées (permissions d'un consentement)."""
    out, seen, who = [], set(), account_of(case)
    records = ((rec, f"{rel}#{i}") for rel in db.audit_pages(case)
               for i, rec in tolerant_records(case, rel))  # page illisible : relevée
    for rec, ref in records:
        if rec.get("id") in seen:
            continue
        seen.add(rec.get("id"))
        actor = db.audit_actor(rec.get("initiatedBy"))
        targets = db.audit_targets_inline(rec.get("targetResources") or [])
        activity_name = rec.get("activityDisplayName")
        parts = [security.target_part(targets),
                 labelled(f"résultat : {rec['result']}", "Résultat", rec["result"]) if rec.get("result") else None]
        whole = None
        if consent := consent_values(rec):
            shown, cut = permissions_parts(consent)
            whole = join(" ; ", [*parts, cut]) if cut else None
            parts.append(shown)
        mention = who.entra_mention(rec)
        if mention:
            parts.append(mention)
            whole = join(" ; ", [whole, mention]) if whole else None
        out.append({"kind": "entra_audit", "item_key": f"event:{rec.get('id')}",
                    "ts_utc": iso_or_none(rec.get("activityDateTime")), "operation_name": activity_name,
                    "operation": activity_name, "detail": join(" ; ", parts), "detail_full": whole,
                    "ip": db.audit_ip(rec.get("initiatedBy")), "actor": actor, "raw_ref": ref, "record": rec, "mention": mention, "consent_text": consent_text(rec)})
    return out


def _propagation(case: Case) -> tuple[list[dict], str | None]:
    report = case.read_activity()
    lost = case.report_lost("activity.json")  # la base garde l'activité : ses lignes restent montrées
    if not lost and not (report and report.get("extractions")):
        lost = NO_ACTIVITY  # une application malveillante peut avoir les siennes
    spec = sources_mod.load_sources()["propagation"]
    # Liens envoyés par Teams : lus comme les envois.
    send = set(spec["send_operations"]) | set(spec["teams_link_operations"])
    sharing = set(spec["sharing_operations"])
    who = account_of(case)
    out = []
    for r in activity.unified_rows(case):
        audit = json.loads(r["audit_data"] or "{}")
        op = r["operation"]
        if op == spec["mail_items_accessed"]:
            owner = next((audit.get(f) for f in spec["mailbox_owner_fields"] if audit.get(f)), None)
            # Boîte inconnue : on ne devine pas qu'elle est celle d'un autre.
            if not owner or who.is_account(owner):
                continue
        elif op not in send and op not in sharing:
            continue
        out.append({"kind": "activity", "item_key": f"event:{r['id'] or r['raw_ref']}", "ts_utc": r["ts_utc"],
                    "operation_name": op, "operation": op,
                    "detail": identity.mentioned(activity.folder_referral(op_detail(op, audit), op, audit), who.mention(audit, r["upn"])), "ip": r["client_ip"],
                    "actor": r["upn"], "session_id": r["session_id"], "raw_ref": r["raw_ref"], "record": audit})
    return out, lost


# --- Sections -------------------------------------------------------------------------

COLUMNS = ["category", "ts_utc", "operation", "detail", "ip", "actor", "photo", "range", "attribution", "flags",
           "reasons", "malicious", "item_key", "raw_ref"]
# Sécurité du compte : une action n'a pas de photo ; n_linked est le nombre de ses événements rattachés.
SECURITY_COLUMNS = [*(c for c in COLUMNS if c != "photo"), "n_linked"]


def verdicts(case: Case, same: dict[str, str] | None = None) -> dict[str, bool]:
    """{clé: verdict}. same : événements reçus des deux journaux (security.pairs) ; leurs deux clés ont le même verdict, le plus récent des
    deux s'ils diffèrent. De même pour une application et ses consentements
   ."""
    try:
        found = db.query(case, "SELECT item_key, malicious FROM account_verdicts ORDER BY updated_utc, rowid")
    except duckdb.Error:  # base antérieure à cette version : table absente ; une base occupée, elle, se dit (ToolFileError)
        return {}
    out = {r["item_key"]: r["malicious"] for r in found}
    order = {key: n for n, key in enumerate(out)}
    for shared in (*(same or {}).items(), *_consents(case, out)):
        if given := [key for key in shared if key in order]:
            out.update(dict.fromkeys(shared, out[max(given, key=order.get)]))
    return out


def _consents(case: Case, given: Iterable[str]) -> list[set[str]]:
    """Clés d'une application et de ses consentements ; rien n'est lu si aucune des clés données ne peut en être une."""
    from . import applications  # applications importe ce module

    return applications.groups(case) if any(k.startswith(("app:", "grant:", "event:")) for k in given) else []


def doubles(case: Case) -> dict[str, str]:
    """{clé de l'audit unifié: clé de l'audit Entra} des événements reçus des deux journaux."""
    entra = _entra_history(case)
    return _security_events(case, _ual_history(case), entra)[1]


_EVIDENCE: dict[str, tuple[tuple, Evidence]] = {}  # dossier → (ce qu'il était, ce qu'on y a lu)


def evidence_of(case: Case) -> Evidence:
    """Relue seulement si le dossier a changé. Une page illisible n'est pas annoncée ici : la page qui demande n'en montre pas les lignes."""
    key, stamp = str(case.root), identity._stamp(case)
    if (kept := _EVIDENCE.get(key)) and kept[0] == stamp:
        return kept[1]
    with noting_unreadable() as lost:
        entra = _entra_history(case)
        events, same = _security_events(case, _ual_history(case), entra)
        found = _evidence(entra, events, same, security.actions([*entra, *events], account_of(case), same))
    if not lost:
        _EVIDENCE[key] = (stamp, found)
    return found


def _evidence(entra: list[dict], events: list[dict], same: dict[str, str], actions: list[security.Action]) -> Evidence:
    both = {**same, **{v: k for k, v in same.items()}}
    items = {e["item_key"]: e for e in (*entra, *events) if e["item_key"] in both}
    ips = {k: (e["ip"] or items[both[k]]["ip"]) if security.Event(e).person else None for k, e in items.items()}
    return Evidence({k: items[other] for k, other in both.items()}, ips | {e.key: a.ip_of(e) for a in actions for e in a.events})


def context_of(case: Case, cfg: Config) -> Context:
    """Ce qu'il faut pour placer les événements d'un dossier."""
    found = activity.attribution_context(case, cfg)
    return Context(upn=case.info.upn, ranges=found.ranges, attribution=found, owner=account_of(case), case=case)


def placed_audit(case: Case, rows: list[dict], seen: Context) -> list[dict]:
    """Lignes de la table entra_audit, avec « Plage » et « Attribution » : la base n'a pas la session, que donne l'enregistrement."""
    records, out = RawRecords(case), []
    for r in rows:
        place, attribution = seen.judged({"kind": "entra_audit", "item_key": f"event:{r['id']}", "ts_utc": r["ts_utc"], "ip": r.get("ip"),
                                          "record": records.get(r["raw_ref"])})
        out.append({**r, "range_id": place, "attribution": attribution})
    return out


def set_verdict(case: Case, item_key: str, malicious: bool | None) -> None:
    """Verdict d'un élément ; celui d'une ligne réunie vaut pour ses deux événements, celui d'un consentement pour son application, et
    remplace celui des autres."""
    same = doubles(case) if item_key.startswith("event:") else {}
    others = {same.get(item_key), *(u for u, e in same.items() if e == item_key)} - {None}
    others = others.union(*(shared for shared in _consents(case, [item_key]) if item_key in shared)) - {item_key}
    db.set_account_verdict(case, item_key, malicious, others)


def judged(case: Case) -> list[bool]:
    """Verdicts donnés, un par élément affiché : une ligne réunie dont les deux événements ont le leur compte une fois, une application et
    ses consentements aussi."""
    found = verdicts(case)
    for shared in _consents(case, found):
        for key in sorted(shared & found.keys())[1:]:
            del found[key]
    if sum(key.startswith("event:") for key in found) < 2:
        return list(found.values())
    same = doubles(case)
    found = {**found, **{k: v for k, v in verdicts(case, same).items() if k in found}}
    return [v for key, v in found.items() if same.get(key) not in found]


def tenant_photo(case: Case) -> tuple[list[str] | None, str | None]:
    """(domaines vérifiés, identifiant du tenant) de la dernière photo réussie de tenant_domains.

    None pour ce que cette photo ne donne pas, ou sans aucune photo (lecture
    refusée, dossier collecté avant cette version). Une photo sans domaine compte
    comme non lue : tout transfert passerait pour externe, y compris vers l'UPN.
    """
    photos = _photos(case, "tenant_domains")
    if not photos:
        return None, None
    orgs = [rec for rec, _, _ in _records(photos[-1][1])]
    domains = sorted({d["name"].lower() for o in orgs for d in o.get("verifiedDomains") or [] if d.get("name")})
    tenant = next((o["id"] for o in orgs if o.get("id")), None)
    return domains or None, tenant


def domains_lost(case: Case) -> UnreadableRawFile | None:
    """Page de tenant_domains qui aurait dû donner tenant_photo, quand elle ne se lit pas ; None si elle se lit, ou si ces
    domaines n'ont jamais été collectés."""
    partial: dict[str, list[UnreadableRawFile]] = {}
    photos = _photos(case, "tenant_domains", partial)
    return partial[photos[-1][0]][-1] if photos and photos[-1][0] in partial else None


def lost_text(lost: UnreadableRawFile | None) -> str | None:
    return f"fichier illisible, {lost.rel} ({lost.reason})" if lost else None


def tenant_display_name(case: Case) -> str | None:
    """Nom de l'organisation (displayName), de la même photo que tenant_photo, ou None.

    Une photo écrite par une version précédente n'en a pas.
    """
    photos = _photos(case, "tenant_domains")
    if not photos:
        return None
    return next((o["displayName"].strip() for o, _, _ in _records(photos[-1][1])
                 if isinstance(o.get("displayName"), str) and o["displayName"].strip()), None)


# --- Licences (1 Collecte) --------------------------------------------

USER_NOT_COLLECTED = "Compte Entra non collecté"
LICENSES_NOT_READ = "licences non lues à ce lancement"
SKUS_NOT_COLLECTED = "noms non lus : source Licences du tenant non collectée"
NO_SUBSCRIPTION = "noms non lus : aucun abonnement renvoyé par subscribedSkus"
DISABLED = "désactivé pour ce compte"


def last_page(case: Case, source_id: str) -> tuple[dict | None, str | None]:
    """(dernière page du dernier lancement où la source est collectée, règle de _photos, ou None ; « fichier
    illisible, … » quand c'est son fichier qui ne se lit pas, sinon None)."""
    partial: dict[str, list[UnreadableRawFile]] = {}
    photos = _photos(case, source_id, partial)
    if not photos:
        return None, None
    if not photos[-1][1]:
        lost = partial.get(photos[-1][0])
        return None, f"fichier illisible, {lost[-1].rel} ({lost[-1].reason})" if lost else None
    data = photos[-1][1][-1][0]
    return (data if isinstance(data, dict) else None), None


def _names_reason(case: Case, sku_page: dict | None, skus: list) -> str | None:
    """Pourquoi les licences du tenant manquent : aucune page licenses, ou page sans abonnement."""
    if sku_page is None:
        entry = next((e for e in (case.read_collection() or {}).get("sources", [])
                      if e.get("source_id") == "licenses"), None)
        why = (entry or {}).get("reason")
        return f"{SKUS_NOT_COLLECTED} ({why})" if why else SKUS_NOT_COLLECTED
    return NO_SUBSCRIPTION if not skus else None


PLAN_ALERT = ("deleted", "suspended", "lockedout")


def _alert(status) -> bool:
    return str(status or "").strip().lower() in PLAN_ALERT


def _plan_rows(user: dict, by_sku: dict[str, dict]) -> list[dict]:
    """Une ligne par plan et par licence du compte. L'attribution d'un plan (assignedPlans) ne dit pas de quelle licence elle vient :
    elle va à chaque licence où il est actif, à défaut à celles où il est désactivé ; une attribution de plus, ou d'un plan qu'aucune
    licence ne porte, a sa ligne sans licence."""
    assigned: dict[str, list[dict]] = {}
    for p in user.get("assignedPlans") or []:
        if isinstance(p, dict):
            assigned.setdefault(gid(p.get("servicePlanId")), []).append(p)
    for found in assigned.values():  # l'attribution en vigueur d'abord
        found.sort(key=lambda p: iso_or_none(p.get("assignedDateTime")) or "", reverse=True)
        found.sort(key=lambda p: _alert(p.get("capabilityStatus")))
    codes = {gid(p.get("servicePlanId")): p.get("servicePlanName") for s in by_sku.values() for p in s.get("servicePlans") or []}
    carried: dict[str, list[dict]] = {}
    out = []

    def row(plan_id, license: str | None, disabled: bool = False) -> dict:
        found = {"plan": plan_name(plan_id, codes.get(gid(plan_id))) if plan_id else None, "license": license, "service": None, "status": None,
                 "assigned_utc": None, "disabled": disabled, "id": gid(plan_id)}
        out.append(found)
        return found

    def fill(found: dict, p: dict) -> None:
        found.update(service=p.get("service"), status=p.get("capabilityStatus"), assigned_utc=iso_or_none(p.get("assignedDateTime")))

    for lic in user.get("assignedLicenses") or []:
        sku = by_sku.get(gid(lic.get("skuId"))) or {}
        name, off = license_name(lic.get("skuId"), sku.get("skuPartNumber")), {gid(d): d for d in lic.get("disabledPlans") or [] if d}
        plans = {gid(p.get("servicePlanId")): p.get("servicePlanId") for p in sku.get("servicePlans") or [] if p.get("servicePlanId")}
        for key, plan_id in {**off, **plans}.items():
            carried.setdefault(key, []).append(row(plan_id, name, key in off))
        if not (plans or off):
            row(None, name)
    for key, found in assigned.items():
        lines = carried.get(key, [])
        for line in [r for r in lines if not r["disabled"]] or lines:
            fill(line, found[0])
        for p in found[1:] if lines else found:
            fill(row(p.get("servicePlanId"), None), p)
    return sorted(out, key=lambda r: (r["disabled"] or _alert(r["status"]), str(r["service"] or "\uffff").casefold(), (r["plan"] or "").casefold(),
                                      (r["license"] or "\uffff").casefold()))


def licenses(case: Case) -> dict:
    """Détail des licences, lu dans les pages brutes, sans réseau.

    {"rows": [{"plan", "license", "service", "status", "assigned_utc", "disabled"}], "n_licenses", "n_plans" : ce que le compte a de
    distinct, "no_license": ses licences ont été lues et il n'en a aucune, "reason": texte ou None, "tenant": [{"license", "status"}], "tenant_reason": texte ou None}.
    """
    sku_page, skus_lost = last_page(case, "licenses")
    skus = [s for s in (sku_page or {}).get("value") or [] if isinstance(s, dict)]
    by_sku = {gid(s.get("skuId")): s for s in skus if s.get("skuId")}
    names = f"noms des licences : {skus_lost}" if skus_lost else _names_reason(case, sku_page, skus)
    out = {"rows": [], "n_licenses": 0, "n_plans": 0, "no_license": False, "reason": None, "tenant_reason": names,
           "tenant": sorted(({"license": license_name(s.get("skuId"), s.get("skuPartNumber")), "status": s.get("capabilityStatus")} for s in skus),
                            key=lambda r: r["license"].casefold())}
    user, user_lost = last_page(case, sources_mod.USER_SOURCE)
    if user is None:
        return out | {"reason": f"Compte Entra : {user_lost}" if user_lost else USER_NOT_COLLECTED}
    rows = _plan_rows(user, by_sku)
    reasons = [LICENSES_NOT_READ] if "assignedLicenses" not in user else []
    if names and rows:
        reasons.append(names)
    return out | {"no_license": user.get("assignedLicenses") == [], "n_licenses": len({gid(lic.get("skuId")) for lic in user.get("assignedLicenses") or []}), "n_plans": len({r["id"] for r in rows if r["id"]}),
                  "reason": " ; ".join(reasons) or None, "rows": [{k: v for k, v in r.items() if k != "id"} for r in rows]}


# --- État du compte Entra (vue Compte, Timeline) ---------------------------------------

ENTRA_NOT_READ = "non lu à ce lancement"
ENTRA_NA = "non disponible"
ENTRA_SYNCED = ("compte synchronisé depuis l'AD local : la documentation ne dit pas si cette date suit un "
                "changement fait dans l'AD")
# (propriété Graph, libellé du bloc, opération de la ligne de Timeline ou None pour une valeur non datée).
ENTRA_FIELDS = (("createdDateTime", "Compte créé le", "compte créé"),
                ("accountEnabled", "Compte activé", None),
                ("lastPasswordChangeDateTime", "Dernier changement de mot de passe", "dernier changement de mot de passe"))
ENTRA_PASSWORD = "lastPasswordChangeDateTime"


def _entra_value(user: dict, key: str) -> tuple[str, str | None]:
    """(texte du bloc, date ISO pour la Timeline ou None)."""
    if key not in user:
        return ENTRA_NOT_READ, None
    value = user[key]
    if value is None or (isinstance(value, str) and not value.strip()):
        return ENTRA_NA, None
    if isinstance(value, bool):
        return ("oui" if value else "non"), None
    if key == "accountEnabled" or not isinstance(value, str):
        return str(value), None
    try:
        ts = iso_or_none(value)
    except ValueError:  # date illisible : affichée telle quelle, jamais placée dans la Timeline
        return value, None
    return ts, ts


def _addresses(case: Case) -> list[tuple[str, str, Dated | str]]:
    """(clé, libellé, texte) des adresses du compte et de ce qu'il est devenu."""
    who = account_of(case)
    typed = lambda a: f"{a}, adresse du dossier" if a == who.typed and a != who.base else a  # noqa: E731
    out: list[tuple[str, str, Dated | str]] = [("address", "Adresse principale", who.base)]
    if who.mail:
        out.append(("mail", "Adresse principale de messagerie", typed(who.mail)))
    for r in sorted(who.former.values(), key=lambda r: r.until, reverse=True):
        moment = dated("renommé le ", when(r.at)) if r.at else dated("renommé entre le ", when(r.after), " et le ", when(r.before))
        by = f" par {r.actor}" if r.actor else " ; sans doute un changement de domaine du client" if r.domain_only else ""
        out.append(("former", "Ancienne adresse", dated(f"{typed(r.old)}, ", moment, by)))
    read = {who.clean(str(p).partition(":")[2]) for p in (who.user or {}).get("proxyAddresses") or [] if str(p).lower().startswith("smtp:")}
    aliases = [typed(a) for a in who.aliases if a in read or a != who.typed]
    out.append(("alias", "Alias", ", ".join(aliases) or ("aucun alias" if who.aliases_read else "alias non lus")))
    if who.typed in who.aliases and who.typed not in read:
        out.append(("typed", "Adresse du dossier", who.typed))
    entry = next((e for e in (case.read_collection() or {}).get("sources") or [] if e["source_id"] == sources_mod.USER_SOURCE), {})
    if who.deleted_utc or entry.get("gone"):
        out.append(("deleted", "Suppression", dated("compte supprimé le ", when(who.deleted_utc)) if who.deleted_utc else identity.GONE_TEXT if "no_account" in (entry["status"], (entry.get("last_read") or {}).get("status")) else entry["reason"]))
    out += [("retired", "Alias retiré", typed(a)) for a in sorted(who.retired)]
    if later := who.newcomers:
        out.append(("other", "Autre compte", dated("Un autre compte a cette adresse, vu depuis le ", when(min(later.values())), ".")))
    if who.previously:
        first, last = who.previously
        out.append(("previous", "Ancien compte", dated("Un ancien compte a eu cette adresse, vu du ", when(first), " au ", when(last), ".")))
    return out


def entra_account(case: Case) -> dict:
    """Bloc « Compte Entra » : trois propriétés de la dernière page d'account_user (règle de licenses),
    sans réseau. {"reason": USER_NOT_COLLECTED ou None, "read_utc", "raw_ref", "fields": [{"key",
    "label", "value", "ts_utc"}]} ; la mention du compte synchronisé suit la date du mot de passe."""
    partial: dict[str, list[UnreadableRawFile]] = {}
    photos = _photos(case, sources_mod.USER_SOURCE, partial)
    pages = photos[-1][1] if photos else []
    user = pages[-1][0] if pages else None
    if not isinstance(user, dict):
        lost = partial.get(photos[-1][0]) if photos else None  # fichier illisible, pas « non collecté »
        kept = next((e for e in (case.read_collection() or {}).get("sources") or [] if e["source_id"] == sources_mod.USER_SOURCE and e["status"] == "no_account"), None)
        reason = f"Compte Entra : fichier illisible, {lost[-1].rel} ({lost[-1].reason})" if lost else f"Compte Entra : {kept['reason']}" if kept else USER_NOT_COLLECTED
        return {"reason": reason, "read_utc": None, "raw_ref": None, "fields": [], "synced": False}
    synced = user.get("onPremisesSyncEnabled") is True
    fields = []
    for key, label, _ in ENTRA_FIELDS:
        text, ts = _entra_value(user, key)
        if key == ENTRA_PASSWORD and synced and ts:  # la mention ne suit qu'une date lisible
            text = f"{text} ; {ENTRA_SYNCED}"
        fields.append({"key": key, "label": label, "value": text, "ts_utc": ts})
    fields += [{"key": key, "label": label, "value": text, "ts_utc": None, "dates": date_places(text)} for key, label, text in _addresses(case)]
    # « page#0 » : la page est un objet unique, que GET …/raw rend en entier pour l'index 0.
    return {"reason": None, "read_utc": run_iso(photos[-1][0]), "raw_ref": f"{pages[-1][1]}#0", "fields": fields,
            "synced": synced}


def entra_timeline_items(case: Case) -> list[dict]:
    """Lignes d'état de la Timeline : une par date du bloc, seulement si elle existe."""
    block = entra_account(case)
    out = []
    for (key, _, operation), field in zip(ENTRA_FIELDS, block["fields"]):
        if operation is None or not field["ts_utc"]:
            continue
        detail = ENTRA_SYNCED if key == ENTRA_PASSWORD and block["synced"] else None
        out.append({"item_key": f"{sources_mod.USER_SOURCE}:{key}", "ts_utc": field["ts_utc"],
                    "operation": f"Compte Entra : {operation}", "detail": detail, "raw_ref": block["raw_ref"]})
    return out


def view(case: Case, cfg: Config) -> dict:
    """Les sections : {section: {"rows": [...], "notice": texte ou None}}."""
    return sections_and_context(case, cfg)[0]


def sections_and_context(case: Case, cfg: Config) -> tuple[dict, dict[str, str], Context]:
    """(sections de view, {clé d'un événement de l'audit unifié : celle du même dans l'audit Entra}, ce qui place les événements), pour la Timeline."""
    attribution = activity.attribution_context(case, cfg)
    domains, tenant = tenant_photo(case)
    ctx = Context(upn=case.info.upn, ranges=attribution.ranges, verified_domains=domains, tenant_id=tenant,
                  attribution=attribution, domains_lost=lost_text(domains_lost(case)), owner=account_of(case), case=case)
    rules = load_rules()
    audit_spec = sources_mod.load_sources()["account_audit"]
    persistence_ops = {same_command(o) for o in sources_mod.persistence_operations()}
    admin_ops = {same_command(o) for o in sources_mod.admin_operations()}

    states = {sid: state_items(case, sid) for sid in STATE_SOURCES}
    for item in states["account_oauth"]:
        if item["kind"] == "oauth_grant":
            item["detail"] = join(" ; ", (item["detail"], _client_detail(item["client_app"], ctx)))
    ual = _ual_history(case)
    if any(tenant_search.about(e["operation_name"]) == "rule" for e in ual):
        _deleted_rules(ual, account_of(case))
    elsewhere = audit_found_elsewhere(case, ual)
    tampering = _tampering([*ual, *elsewhere], ctx)
    entra = _entra_history(case)
    for e in entra:
        e["mfa_registration"] = e["operation_name"] in audit_spec["mfa_registration_activities"]
    who = ctx.who
    passwords, same = _security_events(case, ual, entra)
    actions = security.actions([*entra, *passwords], who, same)
    ctx.evidence = _evidence(entra, passwords, same, actions)
    secured = _security(actions)
    licensed = _licenses_lost(case, entra)

    persistence = [i for sid in ("mailbox_rules", "mailbox_forwarding", "mailbox_permissions", "account_mfa",
                                 "account_devices", "account_oauth") for i in states[sid]]
    persistence += [e for e in ual if ("ual_persistence" in e["sources"] and same_command(e["operation_name"]) in persistence_ops
                                       or e.get("whose") == tenant_search.MINE and (
                                           tenant_search.about(e["operation_name"]) == "rule" or tenant_search.moves_mail(e["record"])))]
    persistence += [e for e in entra if e["operation_name"] in audit_spec["persistence_activities"]]
    admin = list(states["account_roles"])
    admin += [e for e in ual if same_command(e["operation_name"]) in admin_ops]
    admin += [e for e in (*ual, *elsewhere) if e.get("audit_cuts") and e["whose"] == tenant_search.OTHER and who.did(e["record"], e["actor"])]
    admin += [e for e in entra if who.initiated(e["record"])]
    # Mot de passe d'un collègue changé par le compte ; reçu aussi de l'audit Entra, il est déjà là.
    secrets = {security.same_name(o) for o in sources_mod.security_operations()}
    admin += [e for e in ual if security.same_name(e["operation_name"]) in secrets and e["item_key"] not in same
              and not security.on_the_account(e, who)]
    propagation, notice = _propagation(case)

    marks = verdicts(case, same)
    out = {}
    for name, items, note in (("persistance", persistence, None), ("admin", admin, None),
                              ("propagation", propagation, notice)):
        rows = [_row(item, rules, ctx, marks) for item in items]
        out[name] = {"rows": _sorted(rows), "notice": note}
    out["securite"] = {"rows": [{**_row(item, rules, ctx, marks), "linked": item["linked"], "n_linked": len(item["linked"]), "method": item["method"],
                                 "named_in_timeline": item.get("named_in_timeline", False)}
                                for item in sorted([*secured, *tampering, *licensed], key=lambda i: (i["ts_utc"] or "", i["item_key"]))], "notice": None}
    return out, same, ctx


def _security_events(case: Case, ual: list[dict], entra: list[dict]) -> tuple[list[dict], dict[str, str]]:
    """(événements de l'audit unifié que la section suit, ceux reçus aussi de l'audit Entra)."""
    known = {e["item_key"] for e in ual}
    found = [e for e in ual if security.concerns(e["operation_name"], e["record"])]
    found += [e for e in _extracted_security(case) if e["item_key"] not in known]
    return found, security.pairs(entra, found, account_of(case))


def security_actions(case: Case, entra: list[dict] | None = None) -> list[security.Action]:
    """Actions sur la sécurité du compte, celles de la section, sans ses badges ni ses verdicts. entra : _entra_history,
    quand l'appelant l'a déjà."""
    entra = _entra_history(case) if entra is None else entra
    events, same = _security_events(case, _ual_history(case), entra)
    return security.actions([*entra, *events], account_of(case), same)


def _extracted_security(case: Case) -> list[dict]:
    """Actions de la section que l'extraction de l'activité a rendues : elle montre ce que l'audit unifié contient, d'où qu'il vienne
   ."""
    out, who = [], account_of(case)
    names = set(security.followed_names())
    for r in (r for r in activity.unified_rows(case) if (r["operation"] or "").strip().rstrip(".").lower() in names):
        audit = json.loads(r["audit_data"] or "{}")
        if not security.concerns(r["operation"], audit):  # la plupart des modifications de la fiche
            continue
        mention = who.mention(audit, r["upn"])
        out.append({"kind": "ual", "item_key": f"event:{r['id'] or r['raw_ref']}", "ts_utc": r["ts_utc"], "operation_name": r["operation"], "mention": mention,
                    "operation": r["operation"], "detail": identity.mentioned(op_detail(r["operation"], who.readable(audit)), mention), "ip": r["client_ip"], "actor": r["upn"],
                    "session_id": r["session_id"], "raw_ref": r["raw_ref"], "record": audit})
    return out


def _security(actions: list[security.Action]) -> list[dict]:
    """Une ligne par action sur la sécurité du compte. La méthode MFA qu'elle nomme est ajoutée au Détail de son événement principal,
    que les autres sections montrent aussi."""
    out = []
    for a in actions:
        phrase, item = security.method_phrase(a), a.principal.item
        item["deed_ip"] = a.ip  # lu par les règles : le même badge dans toutes les sections
        for e in a.linked:
            e.item["attached"] = True  # l'action compte une fois
        mention = next((m for e in a.events if (m := e.item.get("mention"))), None)
        out.append({**item, "category": a.label, "detail": identity.mentioned(security.detail(a, phrase), mention), "detail_full": None, "actor": a.actor, "ip": a.ip,
                    "linked": a.rows(), "method": phrase,
                    # Le nom de l'opération n'en dit rien : « Update user. », ou un appareil que l'audit unifié ne montre pas.
                    "named_in_timeline": item["kind"] == "ual" and a.category in (*security.METHODS, "device_added", "device_removed")})
        if phrase:
            item["detail"] = join(" ; ", (item["detail"], phrase))
    return out


def _row(item: dict, rules: list[dict], ctx: Context, marks: dict[str, bool]) -> dict:
    flags = flags_for(item, rules, ctx)
    is_event = item["kind"] in EVENT_KINDS
    in_range = ctx.range_text(item)
    photo = None if is_event else item.get("photo")
    return {
        "category": item.get("category") or CATEGORIES[item["kind"]], "ts_utc": item.get("ts_utc"), "operation": item.get("operation"),
        "detail": item.get("detail"), "ip": item.get("ip"), "actor": item.get("actor"),
        # Liste entière des permissions quand le Détail la coupe : pour le filtre, jamais exportée.
        "detail_full": item.get("detail_full"),
        "photo": photo, "range": in_range,
        # Colonne « Photos / plage » du web et d'account show (hors COLUMNS : le CSV et la copie LLM
        # gardent photo et range séparés) : « présent ; plage malveillante 1 », la plage seule pour un
        # événement, la photo seule pour un état sans date.
        "where": dated_join(" ; ", [v for v in (photo, in_range) if v]) or None,
        "attribution": ctx.attribution_of(item),
        "flags": sorted({rule_id for rule_id, _ in flags}), "reasons": dated_join("; ", [r for _, r in flags]) or None,
        "malicious": marks.get(item["item_key"]), "item_key": item["item_key"], "raw_ref": item.get("raw_ref"),
        # Transfert dit externe sans la liste des domaines, dont le fichier est perdu : l'export l'annonce
        # (losses.Losses.export_notices). « destinataire non lu » n'en dépend pas.
        **({"without_domains": True} if ctx.domains_lost and any(
            rule_id == "external_forwarding" and reason != FORWARD_NOT_READ for rule_id, reason in flags) else {}),
    }


def _sorted(rows: list[dict]) -> list[dict]:
    """État d'abord (par catégorie), puis l'historique dans l'ordre chronologique."""
    state = [r for r in rows if r["photo"] is not None]
    events = [r for r in rows if r["photo"] is None]
    state.sort(key=lambda r: (r["category"], r["operation"] or "", r["item_key"]))
    events.sort(key=lambda r: (r["ts_utc"] or "", r["item_key"]))
    return state + events
