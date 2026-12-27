"""Copies pour LLM d'un onglet entier et du JSON d'un enregistrement.

Le texte part chez un fournisseur extérieur : une valeur oubliée est une fuite de
données client. Les jetons sont ceux des copies de tableaux du dossier. Dans un JSON,
un champ connu pour porter une personne, une adresse, une IP ou un poste est masqué
d'après son nom, même quand sa valeur (« Marie ») ne la trahit pas.
"""

from __future__ import annotations

import ipaddress
import json
import re
from collections.abc import Collection

from . import TOOL_SAID, account, applications, entry, exfiltration, journals, leaks, lookups, losses, notices, readings, session_trail, synthesis, tables
from .anonymize import (ADDRESS_TYPES, EMAIL_RE, EXDN_RE, FILELESS, GROUP, GUEST_RE, KINDS, NEUTRAL, PATTERNS, PERSON, PHONE, PII_REMOVED,
                        RECIPIENT_RE, TOKEN_RE, WORDS, Pseudonymizer, field_pieces, rule_field, table_lock)
from .case import Case
from .config import Config
from .raw_records import noting_unreadable

# Onglet : ses tableaux, dans l'ordre de l'écran. 1 Collecte n'y est pas : sa copie contient déjà toute la page.
TABS = {
    "sessions": ["sessions"],
    "synthese": list(synthesis.TABLES),  # les quatre tableaux au-dessus de la liste de 2 Sessions, par leur propre bouton
    "compte": list(tables.ACCOUNT_TABLES),
    "entree": list(tables.ENTRY_TABLES),
    "exfiltration": [*tables.EXFILTRATION_TABLES, "exfiltration_shared"],
    "applications": [applications.EVENTS, applications.OTHERS],
}
TAB_TITLES = {"applications": "Applications", "sessions": "Sessions", "synthese": "Sessions, synthèse des connexions", "compte": "Compte", "entree": "Point d'entrée", "exfiltration": "Exfiltration"}
PAGES = {"applications": "applications", "sessions": "sessions", "synthese": "sessions", "compte": "account", "entree": "entry", "exfiltration": "exfiltration"}  # readings.PAGES
# Ce qui distingue deux groupes de connexions : IP, pays, ASN, user agent, application, ressource, résultat,
# étiquettes.
GROUP_BY = ("ip", "country_code", "asn", "user_agent", "app", "resource", "success", "error_code", "flags")
GROUP_COLUMNS = [*GROUP_BY, "count", "first_ts_utc", "last_ts_utc"]
SIGNIN_COLUMNS = [c for c in tables.COLUMNS["signins"] if c not in ("upn", "session_id", "session_key")]


# --- Onglet entier ------------------------------------------------------------------------------------------

def _tab_rows(case: Case, cfg: Config, tab: str) -> dict[str, list[dict]]:
    """Toutes les lignes de chaque section, chaque vue n'étant calculée qu'une fois."""
    if tab == "sessions":
        return {"sessions": tables.get_rows(case, "sessions")}
    if tab == "synthese":
        found = synthesis.Synthesis(case)
        return {t: synthesis.written(found.rows(t)) for t in synthesis.TABLES}
    if tab == "compte":
        view = account.view(case, cfg)
        return {t: view[name]["rows"] for t, name in tables.ACCOUNT_TABLES.items()}
    if tab == "entree":
        sections = entry.view(case, cfg)["sections"]
        return {t: sections[name]["rows"] for t, name in tables.ENTRY_TABLES.items()}
    if tab == "applications":  # avec les fiches (TabCopy)
        return {}
    view = exfiltration.view(case, cfg)
    rows = {t: view[name]["rows"] for t, name in tables.EXFILTRATION_TABLES.items()}
    search = view["sharing"]["shared_search"]
    if search["launches"] or search["lost"]:  # comme l'écran : ce tableau n'existe qu'après la recherche
        rows["exfiltration_shared"] = view["sharing"]["shared_rows"]
    return rows


def group_signins(rows: list[dict]) -> list[dict]:
    """Une ligne par combinaison de GROUP_BY, avec le nombre et les bornes ; la plus ancienne d'abord."""
    groups: dict[tuple, dict] = {}
    for r in sorted(rows, key=lambda r: r["ts_utc"] or ""):
        g = groups.setdefault(tuple(tuple(r[c]) if c == "flags" else r[c] for c in GROUP_BY), {**{c: r[c] for c in GROUP_BY}, "count": 0,
                                                              "first_ts_utc": r["ts_utc"]})
        g["count"] += 1
        g["last_ts_utc"] = r["ts_utc"]
    return list(groups.values())


class TabCopy:
    """Copie anonymisée pour une IA."""

    def __init__(self, case: Case, cfg: Config, tab: str, sections: list[dict], grouped: bool, masked_only: bool = False, shown_only: bool = False):
        """masked_only : les sessions copiées sont celles que montre « Voir ». shown_only : les seuls tableaux de
        sections (un onglet qui réunit plusieurs tableaux)."""
        self.case, self.tab, self.grouped, self.masked_only = case, tab, grouped, masked_only
        self.cut = readings.copy_lines(case, PAGES[tab], cfg)
        self.window: list[str] = []
        if tab == "entree":
            posed = entry.posed_line(case)
            self.window = [" : ".join(posed)] if posed else []
            self.window += [f"{tables.SECTIONS[f'entry_{name}']} : {line}" for name, lines in readings.uncollected_lines(case, cfg).items() for line in lines]
        if tab == "compte":
            self.window = [f"{tables.SECTIONS['account_securite']} : {line}" for line in notices.copied(case, readings.security_lines(case))]
        asked = {s["table"]: s for s in sections}
        with noting_unreadable() as noted:
            self.all_rows = _tab_rows(case, cfg, tab)
            self.entra = account.entra_account(case) if tab == "compte" and not shown_only else None
            self.apps = applications.view(case, cfg) if tab == "applications" else None
            if self.apps:
                self.all_rows = {t: applications.table_rows(self.apps, t) for t in TABS[tab]}
            if shown_only:
                self.all_rows = {t: rows for t, rows in self.all_rows.items() if t in asked}
        self.losses = losses.Losses(case, noted)
        self.filters = {t: [f for f in asked.get(t, {}).get("filters") or [] if f.get("text")] for t in self.all_rows}
        key = "session_key" if tab == "sessions" else "item_key"
        self.rows = {}
        for table, rows in self.all_rows.items():
            keys = asked.get(table, {}).get("keys")
            wanted = None if keys is None else set(keys)
            self.rows[table] = [r for r in rows if wanted is None or r[key] in wanted
                                or (key == "item_key" and tables.shown_key(r) in wanted)]
        self.signins: dict[str, list[dict]] = {}
        self.trails: dict[str, list[str]] = {}  # suivi des sessions cochées
        if tab == "sessions" and (ticked := [r["session_key"] for r in self.rows["sessions"] if r["malicious"] is True]):
            found = session_trail.Trails(case, cfg)
            # « un résultat vide ne prouve rien » reste à l'écran.
            self.trails = {key: [f"- {line.head} : {session_trail.shown(line, unproven=False)}" for line in found.of(key)] for key in ticked}
        if tab == "sessions":
            shown = [r["session_key"] for r in self.rows["sessions"]]
            for s in tables.get_rows(case, "signins", session_keys=shown):
                self.signins.setdefault(s["session_key"], []).append(s)

    def _connections(self, session_key: str, grouped: bool) -> list[dict]:
        rows = self.signins.get(session_key, [])
        return group_signins(rows) if grouped else rows

    def sizes(self, grouped: bool) -> dict[str, int]:
        """Nombre de lignes de chaque section de la copie."""
        sizes = {tables.SECTIONS[t]: len(rows) for t, rows in self.rows.items()}
        if self.tab == "sessions":
            sizes["Connexions"] = sum(len(self._connections(k, grouped)) for k in self.signins)
        return sizes

    def _missing(self) -> list[str]:
        """Fichiers illisibles qui portaient des éléments de l'onglet."""
        parts = [*([losses.ENTRA_BLOCK] if self.entra else []), *self.rows]
        return list(dict.fromkeys(line for t in parts for line in self.losses.copy_questions(t)))

    def _notes(self) -> list[str]:
        """Ce qui manque ou a changé dans les fichiers de l'onglet, pour son en-tête."""
        originals = [f"{tables.SECTIONS[t]} : {line}" for t, rows in self.rows.items()
                     for line in self.losses.original_lines(t, rows)]
        parts = {**self.rows, **({losses.ENTRA_BLOCK: []} if self.entra else {})}
        rules = losses.flagged_lines(self.case) if self.tab in losses.FLAGGED_TABS else []
        return notices.copied(self.case, self._missing() + originals + self.losses.modified_lines(parts, copied=True) + rules)

    def warning(self) -> dict | None:
        """Confirmation demandée au-delà de LLM_MAX_ROWS lignes au total, sinon None."""
        sizes = self.sizes(self.grouped)
        total = sum(sizes.values())
        _, lost = tables.names_and_lost(self.case)  # une seule confirmation pour la taille et les noms
        missing = notices.copied(self.case, self._missing())
        if total <= tables.LLM_MAX_ROWS and not lost and not missing:
            return None
        parts = []
        if total > tables.LLM_MAX_ROWS:
            heavy = sorted((item for item in sizes.items() if item[1]), key=lambda item: -item[1])[:3]
            text = (f"{total} lignes au total, au-delà de {tables.LLM_MAX_ROWS}. Sections les plus lourdes : "
                    + ", ".join(f"{name} ({n})" for name, n in heavy) + ".")
            if self.tab == "sessions" and not self.grouped:
                text += f" Avec les connexions regroupées, la copie aurait {sum(self.sizes(True).values())} lignes."
            parts.append(text)
        return {"warning": " ".join(parts + tables.names_lost_lines(lost) + missing), "n_rows": total}

    def text(self, keep_clear=(), collecting: bool = False) -> str:
        with table_lock(self.case.pseudonyms_path):
            return self._text(keep_clear, collecting)

    def _text(self, keep_clear, collecting: bool) -> str:
        ps = Pseudonymizer(self.case.pseudonyms_path, keep_clear)
        names, lost = tables.names_and_lost(self.case)
        ps.learn(**names)
        # Adresses de toutes les sections connues d'abord : la même valeur a le même jeton d'un tableau à l'autre.
        for rows in (*self.rows.values(), *self.signins.values()):
            ps.note_addresses(rows)
        body = [ps.text(line) for line in (self._entra_lines() if self.entra else self._app_lines() if self.apps else [])]
        copied: dict[str, list[str]] = {}  # lignes de données déjà pseudonymisées de chaque section
        for table, rows in self.rows.items():
            body += ["", f"## {tables.SECTIONS[table]}", ""]
            if table == "entry_leaks":
                body += [leaks.spec()["attribution"], ""]
            lines = copied.setdefault(table, [])
            if self.tab == "sessions":
                for n, row in enumerate(rows, start=1):
                    session = tables.table_lines(ps, table, [row], tables.COLUMNS[table])
                    body += [f"### Session {n}", "", *session, ""]
                    lines += session[2:]
                    if trail := self.trails.get(row["session_key"]):
                        body += ["Suivi de la session, entre les journaux :", "", *(ps.text(line) for line in trail), ""]
                    body += [*tables.table_lines(ps, "signins", self._connections(row["session_key"], self.grouped),
                                                 GROUP_COLUMNS if self.grouped else SIGNIN_COLUMNS), ""]
            elif rows:
                section = tables.table_lines(ps, table, rows, tables.COLUMNS[table])
                body += section
                lines += section[2:]
            if not rows:
                body.append("Aucune ligne.")
        total = sum(self.sizes(self.grouped).values())
        head = tables.context_lines(self.case, ps, f"onglet « {TAB_TITLES[self.tab]} »", total, collecting)
        head += self.window + tables.names_lost_lines(lost) + self._notes()
        head += [f"- {tables.SECTIONS[t]} : {len(self.rows[t])} sur {len(rows)}{self._filters(ps, t, copied[t])}"
                 for t, rows in self.all_rows.items()]
        if self.tab == "sessions":
            head.append("Connexions de chaque session : " + (
                "regroupées, une ligne par combinaison d'IP, pays, ASN, user agent, application, ressource, résultat et étiquettes (flags)"
                if self.grouped else "une ligne par connexion"))
        cited = lookups.citations(self.case, [r for rows in (*self.rows.values(), *self.signins.values()) for r in rows])
        top = [*tables.mask_sessions(ps, self.cut), ps.text("\n".join(head)), *self._exclusions(ps), *cited]
        text = "\n".join([*top, *tables.same_account(self.case, ps, "\n".join([*top, *body]))]) + "\n" + "\n".join(body) + "\n"
        ps.save()
        return text

    def _exclusions(self, ps: Pseudonymizer) -> list[str]:
        """Exclusions de 2 Sessions, chaque valeur masquée d'après son type."""
        if self.tab not in ("sessions", "synthese"):
            return []
        shown = [r["session_key"] for r in self.rows.get("sessions", [])]
        return synthesis.exclusion_lines(self.case, next(iter(self.rows)), "cette copie", shown, self.masked_only, synthesis.masker(ps))

    def _filters(self, ps: Pseudonymizer, table: str, lines: list[str]) -> str:
        if not self.filters[table]:
            return ""
        shown = [f"{f['column'] or 'toutes les colonnes'} contient « {self._needle(f['text'], lines)} »"
                 for f in self.filters[table]]
        return " ; filtres : " + ", ".join(shown)

    @staticmethod
    def _needle(needle: str, lines: list[str]) -> str:
        """Texte d'un filtre : écrit seulement s'il est déjà en clair dans les lignes copiées de sa section,
        sans la casse comme le filtre de l'écran ; sinon « valeur masquée ».
        L'outil ne peut pas reconnaître un nom absent du dossier : ce qu'il ne voit pas en clair reste caché."""
        return needle if needle.lower() in "\n".join(lines).lower() else "valeur masquée"

    def _app_lines(self) -> list[str]:
        """Fiche, verdict et phrases de chaque application, telles qu'à l'écran."""
        lines = ["", "## Applications", "", *notices.copied(self.case, [t for t in (self.apps["incomplete_text"], self.apps["empty"]) if t])]
        for app in self.apps["apps"]:
            lines += ["", f"### {app['name']}", "", *(f"- {journals.minutes(t)}" for t in (*applications.card(app), *applications.sentences(app)))]
        return lines

    def _entra_lines(self) -> list[str]:
        """Bloc « Compte Entra », tel qu'à l'écran, en tête de la copie de l'onglet Compte."""
        block = self.entra
        lines = ["", "## Compte Entra", ""]
        if block["reason"]:
            return lines + [block["reason"]]
        return lines + [f"Lu le {block['read_utc']}", "", *(f"- {f['label']} : {f['value']}" for f in block["fields"])]


# --- JSON d'un enregistrement --------------------------------------------------------------------------------

REMOVED = {"geocoordinates"}
# Champs qui nomment une personne, un groupe, un poste, une adresse, une IP, un téléphone ; nom sans la casse. Ceux
# d'une règle ou d'une commande Exchange sont dans anonymize.RULE_FIELDS, communs aux tableaux.
FIELDS = {
    **dict.fromkeys((
        "userprincipalname", "userid", "userids", "upn", "mail", "email", "emailaddress", "othermails", "proxyaddresses",
        "mailboxownerupn", "mailboxupn", "destmailboxownerupn", "memberupn", "signinidentifier", "senderaddress",
        "recipientaddress", "recipientlist", "primarysmtpaddress", "windowsemailaddress", "sendasusersmtp",
        "sendonbehalfofusersmtp", "targetuserorgroupname", "invitee", "address", "recipients"), "email"),
    **dict.fromkeys((
        "userdisplayname", "logonuserdisplayname", "givenname", "surname", "mailnickname", "alias", "mailboxownerid",
        "modifiedobjectresolvedname", "user", "trustee", "member", "mailbox", "owner", "manager",
        "createdby", "lastmodifiedby"), "person"),
    **dict.fromkeys(("groupname", "teamname", "channelname", "chatname"), "group"),
    **dict.fromkeys(("devicename", "devicedisplayname", "machinename", "machinedomaininfo", "clientmachinename", "hostname",
                     "workstation"), "host"),
    **dict.fromkeys(("ipaddress", "clientip", "clientipaddress", "actoripaddress", "ipaddressfromresourceprovider",
                     "globalsecureaccessipaddress", "fromip", "toip"), "ip"),
    **dict.fromkeys(("phonenumber", "telephonenumber", "mobile", "mobilephone", "businessphones", "alternativephonenumber",
                     "voiceonlyphonenumber"), "phone"),
    **dict.fromkeys(("organizationname", "hometenantname", "actorhometenantname"), "domain"),
}
DISPLAY_NAMES = {  # displayName : d'après l'objet qui le porte, sinon d'après la source de l'enregistrement
    "devicedetail": "host", "user": "person", "members": "person", "manager": "person",
    "account_mfa": "host", "account_devices": "host", "account_user": "person",
}
TARGET_TYPES = {"user": "person", "group": "group", "device": "host"}
AGENTS = {"useragent", "user-agent", "clientinfostring"}  # jamais un nom de poste : même exception que les tableaux
# Comme AGENTS, aucune IP cherchée : « Rich Client 4.53.1.0 », et le numéro de version d'un système.
VERSIONED = {"browser", "browsertype", "os", "operatingsystem", "operatingsystemversion"}
RULE_KINDS = {PERSON, GROUP, PHONE}
STEP = "step"  # authenticationMethodDetail d'une étape de connexion
STEP_PASSWORD = "step_password"
# Numéro de téléphone, même masqué en partie par Microsoft : « +XX XXXXXXXX78 ».
STEP_PHONE_RE = re.compile(r"\+?[\dXx*•(][\dXx*•.()\s-]*(?:(?:x|ext\.?)\s*\d+)?", re.IGNORECASE)


def _step(ps: Pseudonymizer, kind: str, text: str) -> str:
    """Appareil ou téléphone d'une étape de connexion. Avec un mot de
    passe, le texte dit son origine : seul un identifiant y est masqué."""
    bare = text.strip()
    if kind == STEP_PASSWORD or not bare or bare == PII_REMOVED or bare.lower() in NEUTRAL:
        return ps.text(text, device_lines=False)
    phone = STEP_PHONE_RE.fullmatch(bare) and re.search(r"\d", bare)
    return ps.token("phone" if phone else "host", text)


def _field(ps: Pseudonymizer, kind: str, text: str, hosts: bool = True) -> str:
    """Valeur d'un champ connu. Ce que la reconnaissance de texte laisse passer est masqué en entier."""
    bare = text.strip()
    if not bare or text == PII_REMOVED or bare.lower() in NEUTRAL:
        return text
    if kind in RULE_KINDS:
        return ps.recipient(kind, text)
    if kind in (STEP, STEP_PASSWORD):
        return _step(ps, kind, text)
    if kind in ps.keep and kind != "email":  # un champ d'adresse porte aussi des noms, qui ont leur case
        return ps.text(text, hosts, device_lines=False)
    if kind == "ip":
        # « 192.0.2.1:443 », « [2001:db8::1]:443 » : l'adresse seule, pour le même jeton que dans les tableaux.
        port = re.fullmatch(r"\[([^\]]+)\](?::\d+)?|([\d.]+):\d+", bare)
        address = (port[1] or port[2]) if port else bare
        try:
            ipaddress.ip_address(address)
        except ValueError:
            masked = ps.text(text, hosts, device_lines=False)
            return ps.token("ip", text) if masked == text and re.search(r"\d", text) else masked
        return text.replace(address, ps.token("ip", address))
    if kind == "phone":
        return ps.token("phone", text) if len(re.findall(r"\d", text)) >= 4 else ps.text(text, hosts, device_lines=False)
    if kind == "email" and (re.fullmatch(EMAIL_RE, bare) or re.fullmatch(GUEST_RE, bare)):
        return ps.value("email", text)
    # « smtp:x@evil.example » : le type reste, l'adresse a le jeton qu'elle a sans lui.
    if kind == "email" and (typed := re.match(r"\s*(?:smtp|sip):(?=\S+@)", text, re.IGNORECASE)):
        return typed[0] + _field(ps, kind, text[typed.end():], hosts)
    if kind == "email" and (rcpt := RECIPIENT_RE.match(text)) and rcpt["name"].strip():
        # « "Marie Dupont" [EX:/o=…] » : le nom a le jeton qu'il a partout ailleurs, même d'un seul mot ;
        # l'adresse ou le chemin Exchange, celui du texte.
        name = rcpt["name"].strip()
        bracket = rcpt.start("type") - 1
        shown = ps.value("email", name) if re.fullmatch(EMAIL_RE, name) else ps.token("person", name)
        return text[:bracket].replace(name, shown, 1) + ps.text(text[bracket:], hosts, device_lines=False)
    masked = ps.text(text, hosts, device_lines=False)
    left = re.sub(f"{EXDN_RE}|{EMAIL_RE}", "", TOKEN_RE.sub("", masked))
    if not re.search(r"\w", left):
        return masked
    name = "person" if kind == "email" else kind  # une adresse sans « @ » est un nom de compte
    return masked if name in ps.keep else ps.token(name, text)


def _kind(key: str, parent: str | None, owner: dict, source: str) -> str | None:
    """Type de la valeur d'un champ, ou None quand seul son texte peut la trahir."""
    k = key.lower()
    if k == "displayname":
        if parent == "targetresources":
            return TARGET_TYPES.get(str(owner.get("type")).lower())
        # Dans modifiedProperties, c'est le nom de la propriété ; sous un autre objet, rien ne dit une personne.
        return DISPLAY_NAMES.get(parent or source)
    if k == "principaldisplayname":
        return {"serviceprincipal": None, "group": "group"}.get(str(owner.get("principalType")).lower(), "person")
    if k == "identity":  # l'état d'une boîte nomme son propriétaire ; l'enveloppe d'un événement porte un GUID
        return "person" if source.startswith("mailbox_") else None
    if k == "objectid":
        # Cmdlet Exchange : « …\marie » ; ailleurs, l'URL d'un fichier ou l'identifiant d'une application.
        return "person" if "Parameters" in owner or "ModifiedObjectResolvedName" in owner else None
    if k == "authenticationmethoddetail":
        return STEP_PASSWORD if str(owner.get("authenticationMethod")).strip().lower() == "password" else STEP
    return rule_field(k) or FIELDS.get(k)


def _property_kind(name: str, target: str | None, operation: str) -> str | None:
    """Type de la valeur d'un couple nom / valeur (paramètre, propriété modifiée, détail)."""
    k = name.lower()
    owner, _, last = k.rpartition(".")
    if last == "displayname":
        if owner:  # « MicrosoftAuthenticatorAuthenticationMethod.DisplayName » : le nom d'un appareil
            return "host" if owner.endswith("authenticationmethod") else TARGET_TYPES.get(owner)
        if target is not None:
            return TARGET_TYPES.get(target)
        return None if re.search(r"application|service principal", operation, re.IGNORECASE) else "person"
    return rule_field(last) or FIELDS.get(last) or {"identity": "person", "to": "email"}.get(k)


# Règle créée dans Outlook : ServerRule répète l'adresse d'un destinataire en base64,
# et son nom sans rien qui l'annonce.
BINARY = 258  # PropType d'une valeur binaire
_CUT_FIELD = re.compile(r'("(\w+)"\s*:\s*")([^"]+)')
_CUT_VALUE = re.compile(r'("(?:Raw)?Value"\s*:\s*")([^"]+)')


# « Target » de type 1, dans l'audit unifié : le nom affiché de la cible, sans dire de quoi.
DISPLAY_NAME = "1"
_OF_APPLICATION = re.compile(r"service principal|delegated permission grant|app role assignment|application", re.IGNORECASE)
# Ce qui reste du nom d'une opération qui ne porte que sur une application, une fois celle-ci retirée.
_NEUTRAL_WORDS = {"add", "update", "remove", "delete", "hard", "soft", "restore", "set", "consent", "to", "from", "of", "and", "certificates", "secrets", "management",
                  "credentials", "disable", "enable"}
_OF_USER = re.compile(r"\buser\b|password|\baccount\b|StsRefreshToken", re.IGNORECASE)


def _target_kind(operation: str) -> str | None:
    """Type du nom affiché de la cible ; None : celui d'une application, qui reste lisible. Dans le doute, le nom est masqué."""
    left = re.findall(r"[^\W\d_]+", _OF_APPLICATION.sub(" ", operation).lower())
    if _OF_APPLICATION.search(operation) and set(left) <= _NEUTRAL_WORDS:
        return None
    return "person" if _OF_USER.search(operation) and not re.search(r"\bgroup\b", operation, re.IGNORECASE) else "group"


def _rule_property(ps: Pseudonymizer, text: str, binary: bool) -> str:
    if text.strip().lower() in ADDRESS_TYPES:
        return text
    return ps.token("word", text) if binary else ps.recipient(PERSON, text)


def mask_record(ps: Pseudonymizer, record: dict, source: str, apps: Collection[str] = ()):
    """Copie pseudonymisée d'un enregistrement : mêmes clés, même structure, sans les coordonnées. Aucun texte n'y
    échappe à la recherche d'IP pour ses premiers mots (« Client : … ») : seuls des noms de champ l'en exceptent.
    apps : noms des applications que le dossier connaît, sans la casse (applications.names)."""
    searched = {WORDS: ps.address_word, PATTERNS: ps.address_pattern}

    def leaf(text: str, kind: str | None, parent, target, operation) -> str:
        if text.strip()[:1] in ("{", "[", '"'):
            try:
                inner = json.loads(text)
            except ValueError:
                inner = None
            if isinstance(inner, (dict, list, str)):
                masked = walk(inner, kind, parent, target, operation)
                return text if masked == inner else json.dumps(masked, ensure_ascii=False)
            if parent == "serverrule":  # coupé par Microsoft : ses valeurs ne disent plus ce qu'elles sont
                text = _CUT_VALUE.sub(lambda m: m[1] + _rule_property(ps, m[2], True), text)
            elif inner is None:  # JSON coupé ou cassé : chaque champ y est encore masqué d'après son nom
                text = _CUT_FIELD.sub(lambda m: m[1] + (_field(ps, found, m[3]) if (found := FIELDS.get(m[2].lower())) else m[3]), text)
        if kind in searched:
            return "".join(w if i % 2 else searched[kind](w) for i, w in enumerate(field_pieces(kind, text)))
        if parent and parent.endswith("version") and re.fullmatch(r"[\d.]+", text):
            return text  # « 120.0.0.0 » a la forme d'une IP
        # Dossier OneDrive écrit sans son hôte : « personal/marie_contoso_com/Documents ».
        text = re.sub(r"(?i)^(/?personal/)([^/]+)", lambda m: m[1] + ps.onedrive_owner(m[2]), text)
        hosts = parent not in AGENTS
        if parent in VERSIONED:
            return ps.text(text, hosts, ips=False, device_lines=False, files=False)
        return _field(ps, kind, text, hosts) if kind else ps.text(text, hosts, device_lines=False, files=parent not in FILELESS)

    def walk(value, kind, parent, target, operation):
        """parent : nom du champ qui porte value ; target : type de la cible d'audit qui la contient."""
        if isinstance(value, str):
            return leaf(value, kind, parent, target, operation)
        if isinstance(value, list) and kind in searched:  # un mot par élément, même s'il contient une virgule
            return [searched[kind](v) if isinstance(v, str) else walk(v, kind, parent, target, operation) for v in value]
        if isinstance(value, list):
            return [walk(v, kind, parent, target, operation) for v in value]
        if not isinstance(value, dict):
            return value
        operation = str(value.get("Operation") or value.get("operation") or value.get("activityDisplayName") or operation)
        if parent == "targetresources":
            target = str(value.get("type")).lower()
        name = next((value[k] for k in ("Name", "name", "Key", "key") if isinstance(value.get(k), str)), None)
        if parent == "modifiedproperties":
            name = value.get("displayName") or name
        words = [w for key, item in value.items() if (field := rule_field(key)) and isinstance(item, (str, list))
                 for w in ps.cited_words(field, item)]
        out = {}
        binary = value.get("PropType") == BINARY
        for key, item in value.items():
            low = key.lower()
            if low in REMOVED:
                continue
            if low in ("value", "rawvalue") and isinstance(item, str) and "PropType" in value and (binary or parent == "values"):
                out[key] = _rule_property(ps, item, binary)
                continue
            if parent == "target" and low == "id" and isinstance(item, str) and str(value.get("Type")) == DISPLAY_NAME:
                kind_of = None if item.strip().casefold() in apps else _target_kind(operation)
                out[key] = _field(ps, kind_of, item) if kind_of else ps.text(item, device_lines=False)
                continue
            if low == "description" and words and isinstance(item, str):  # le résumé de la règle cite ces noms
                out[key] = ps.text_with_words(item, words)
            elif name is not None and low in ("value", "newvalue", "oldvalue"):
                out[key] = walk(item, _property_kind(str(name), target, operation), str(name).lower(), target, operation)
            else:
                out[key] = walk(item, _kind(key, parent, value, source), low, target, operation)
        return out

    # Deux passages : un prénom reconnu par son champ est ensuite masqué dans un texte qui le précédait.
    walk(record, None, None, None, "")
    return walk(record, None, None, None, "")


def raw_text(case: Case, record: dict, ref: str, keep_clear=()) -> str:
    """Avertissement, puis l'enregistrement pseudonymisé."""
    with table_lock(case.pseudonyms_path):
        return _raw_text(case, record, ref, keep_clear)


def _raw_text(case: Case, record: dict, ref: str, keep_clear) -> str:
    ps = Pseudonymizer(case.pseudonyms_path, keep_clear)
    names, lost = tables.names_and_lost(case)
    ps.learn(**names)
    body = mask_record(ps, record, ref.split("/")[1], applications.names(case))
    kept = [tables.KIND_LABELS[k] for k in KINDS if k in ps.keep]
    masked = [tables.KIND_LABELS[k] for k in KINDS if k not in ps.keep]
    lines = [
        f"Enregistrement Microsoft pseudonymisé par {TOOL_SAID}.",
        f"Est masqué, par les mêmes jetons que les tableaux du dossier : {', '.join(masked) or 'rien'}. "
        "Les coordonnées géographiques sont retirées.",
        *filter(None, [tables.word_line(ps.keep)]),
        "Reste en clair : pays, ville, ASN, navigateur, système, applications, codes, dates"
        + (f" ; et, à la demande de l'analyste : {', '.join(kept)}." if kept else "."),
        "Peut rester en clair, à relire avant l'envoi : un nom d'un seul mot ou inconnu du dossier dans un texte libre "
        "(objet de mail, requête), et un champ que l'outil ne connaît pas.",
        *tables.names_lost_lines(lost), *losses.record_lines(case, ref),
    ]
    ps.save()
    return "\n".join(lines) + "\n\n" + json.dumps(body, ensure_ascii=False, indent=2) + "\n"
