"""Point d'entrée : ce qui précède la compromission.

Ancre : la première connexion de la première session cochée malveillante. La
fenêtre va de l'ancre moins N heures à l'ancre, sauf si l'analyste en a posé une
autre : la sienne s'applique alors partout, même sans session malveillante
(frame). Sans ancre ni fenêtre posée, pas de point d'entrée.

Cinq rubriques, calculées à la lecture à partir de raw/, case.duckdb et des
verdicts ; seule la fenêtre posée est en base (l'ancre suit les verdicts) :

- Mails lus : les MailItemsAccessed de la fenêtre, extraits
  par EntryExtractor (raw/entry_ual/). Un Bind nomme chaque message
  (InternetMessageId) : il prouve une lecture, et le message trace
  (raw/entry_trace/) donne son expéditeur et son objet ; l'objet que porte
  l'enregistrement d'audit sert quand le message trace ne le donne pas. Un Sync ne nomme pas les
  messages : les reçus de la fenêtre (trace par destinataire) sont listés, sans
  jamais être dits lus.
- Teams : les UserAccepted de la même fenêtre ; les
  messages de l'expéditeur, tracés à son nom, ne sont pas recherchés.
- Échecs de connexion antérieurs à la fin de la fenêtre, groupés par IP et code d'erreur.
- Audit Entra antérieur à la fin de la fenêtre.
- Fuites : la dernière réponse de Have I Been Pwned (leaks.py).
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta

from . import account, activity, db, identity, integrity, journals, leaks, names
from . import activity_parsers as parsers
from . import sources as sources_mod
from .case import Case, CaseError
from .config import Config
from .details import dated_join
from .normalize import ual_record
from .raw_records import RawRecords, UnreadableRawFile, page_records, tolerant_records  # page illisible : relevée pour le bandeau
from .timeutil import day, iso_or_none, parse_utc, to_iso, utcnow

SECTIONS = ("mails", "teams", "failures", "audit", "leaks")
TEAMS_NOTE = ("Ce que cette personne a écrit n'est pas dans le dossier : Microsoft l'enregistre à son nom, et l'outil ne cherche que sous celui du compte. "
              "Pour le lire, ouvrir la conversation dans le Teams du compte.")
NO_ANCHOR = "aucune session malveillante, aucune fenêtre posée : pas de point d'entrée"
EARLIER = ("La session malveillante du {} UTC commence avant la fin de la fenêtre ({} UTC) : l'entrée est peut-être "
           "antérieure.")
NO_EXTRACTION = "aucune extraction du point d'entrée : « Extraire le point d'entrée » pour lire les mails de la fenêtre"
NO_EXTRACTION_TEAMS = ("aucune extraction du point d'entrée : « Extraire le point d'entrée » pour lire les "
                       "acceptations de conversation Teams de la fenêtre")
NOT_FOUND = "non trouvé dans le message trace"
OUT_OF_TRACE = "hors de la rétention du message trace (90 jours)"
NOT_TRACED = "message trace non encore interrogé"
TRACE_LOST = "résultat du message trace dans un fichier illisible : {files}"
NOT_ASKED = "expéditeur non demandé à Exchange"  # accès sans type : aucune requête
SYNC_NOTE = "dossier synchronisé, lecture non prouvée"
READ_KIND = "lu (Bind)"
SYNC_KIND = "Sync (dossier synchronisé)"
RECEIVED_KIND = "reçu, dossier synchronisé"
UNKNOWN_KIND = "type d'accès non disponible"

MAIL_COLUMNS = ["kind", "read_ts_utc", "range_id", "attribution", "ip", "folder", "message_id", "received_ts_utc", "sender", "recipient",
                "subject", "trace_status", "note", "item_key", "raw_ref"]
FAILURE_COLUMNS = ["ip", "error_code", "count", "first_ts_utc", "last_ts_utc", "country_code", "asn", "flags",
                   "n_sessions"]
AUDIT_COLUMNS = ["ts_utc", "range_id", "attribution", "activity", "category", "result", "initiated_by", "ip", "targets", "item_key", "raw_ref"]
TEAMS_COLUMNS = ["ts_utc", "range_id", "attribution", "ip", "conversation", "members", "item_key", "raw_ref"]


# --- Ancre et fenêtre -----------------------------------------------------------

def anchor(case: Case) -> datetime | None:
    """Première connexion de la première session malveillante, ou None."""
    malicious = [s for s in activity.load_sessions(case) if s.malicious]
    return min(s.first for s in malicious) if malicious else None


def window(cfg: Config, at: datetime) -> activity.Interval:
    return at - timedelta(hours=cfg.entry_window_hours), at


@dataclass(frozen=True)
class Frame:
    """window : la fenêtre qui s'applique, posée ou calculée ; None sans l'une ni l'autre. set_utc : date de la fenêtre posée."""
    anchor: datetime | None
    computed: activity.Interval | None
    window: activity.Interval | None
    set_utc: str | None

    @property
    def alert(self) -> str | None:
        """Fenêtre posée dont la fin suit le début d'une session malveillante, la plus ancienne. « UTC » suit chaque heure :
        « Heure locale » ne les change pas."""
        if not self.set_utc or self.anchor is None or self.anchor >= self.window[1]:
            return None
        return EARLIER.format(*(f"{at:%d/%m/%Y %H:%M}" for at in (self.anchor, self.window[1])))


def _posed(case: Case) -> tuple[activity.Interval | None, str | None]:
    posed = db.posed_window(case)
    return ((parse_utc(posed["from_utc"]), parse_utc(posed["to_utc"])), posed["set_utc"]) if posed else (None, None)


def frame(case: Case, cfg: Config) -> Frame:
    """La fenêtre du dossier, d'où qu'elle vienne : tout ce qui en dépend la lit ici."""
    at = anchor(case)
    computed = window(cfg, at) if at else None
    posed, set_utc = _posed(case)
    return Frame(at, computed, posed or computed, set_utc)


def end_of(case: Case) -> datetime | None:
    """Fin de la fenêtre qui s'applique : elle ne dépend pas du réglage."""
    posed, _ = _posed(case)
    return posed[1] if posed else anchor(case)


def chosen_window(from_utc: str | None, to_utc: str | None, now: datetime) -> tuple[str, str]:
    """Bornes d'une fenêtre à poser ;  Le début trop ancien se compare au jour. Aucune durée maximale."""
    for name, value in (("Début", from_utc), ("Fin", to_utc)):
        if not value:
            raise CaseError(f"{name} : choisir un jour.")
    try:
        start, end = (parse_utc(v, assume_utc=False).replace(microsecond=0) for v in (from_utc, to_utc))
    except ValueError:
        raise CaseError("Date ou heure incomplète.") from None

    def said(at: datetime) -> str:
        return f"{to_iso(at).replace('T', ' ').replace('Z', '')} UTC"

    if end > now:
        raise CaseError(f"La fin ({said(end)}) est postérieure à maintenant.")
    kept = sources_mod.max_known_retention_days()
    if start.date() < (now - timedelta(days=kept)).date():
        raise CaseError(f"Le début ({said(start)}) est trop ancien : aucune source ne garde plus de {kept} jours.")
    if start >= end:
        raise CaseError(f"Le début ({said(start)}) n'est pas avant la fin ({said(end)}).")
    return to_iso(start), to_iso(end)


def posed_text(set_utc: str) -> str:
    """« posée à la main le 23/12/2026 »."""
    return f"posée à la main le {day(set_utc)}"


POSED = "Fenêtre du point d'entrée posée à la main"


def posed_line(case: Case) -> tuple[str, str] | None:
    """(POSED, « du … au … (UTC), le … ») : ce que disent d'une fenêtre posée les copies pour LLM et la première page du rapport
    complet ; None quand elle est calculée."""
    win, set_utc = _posed(case)
    return (POSED, "du {} au {} (UTC), le {}".format(*(f"{at:%d/%m/%Y %H:%M:%S}" for at in win), day(set_utc))) if win else None


def bounds(win: activity.Interval | None) -> dict | None:
    return {"from_utc": to_iso(win[0]), "to_utc": to_iso(win[1])} if win else None


def trace_floor(now: datetime) -> datetime:
    """Plus ancienne date que le message trace peut encore rendre."""
    return now - timedelta(days=sources_mod.source("message_trace")["history_days"])


def norm_id(value: str) -> str:
    """InternetMessageId comparé sans chevrons ni casse : la doc dit qu'il « might include angle brackets »."""
    return str(value).strip().strip("<>").strip().lower()


# --- MailItemsAccessed ---------------------------------------------------------------

def _named(items) -> dict:
    return {i.get("Name"): i.get("Value") for i in items or [] if isinstance(i, dict)}


def access_type(audit: dict) -> str | None:
    """MailAccessType, lu dans OperationProperties ou dans AuditData (la doc cite les deux)."""
    spec = sources_mod.source("entry_ual")
    name = spec["access_type_field"]
    for location in spec["access_type_locations"]:
        holder = audit.get(location) if location != "AuditData" else audit
        if isinstance(holder, list):
            value = _named(holder).get(name)
        elif isinstance(holder, dict):
            value = holder.get(name)
        else:
            value = None
        if isinstance(value, str) and value.strip():
            return value.strip()
    return None


def is_access(record: dict, value: str) -> bool:
    """MailAccessType d'un enregistrement comparé sans la casse ; la valeur gardée reste celle de l'UAL."""
    return str(record.get("access") or "").lower() == value.lower()


def _path(value) -> str | None:
    """Chemin d'un dossier (objet {Path} ou texte) ; « Not Available » compte comme une absence."""
    if isinstance(value, dict):
        value = value.get("Path")
    value = parsers.folder_path(value)
    return value.strip() if isinstance(value, str) and value.strip() else None


def messages_of(audit: dict) -> list[tuple[str, str | None, str | None]]:
    """(InternetMessageId, dossier, objet) des messages nommés par l'enregistrement, sans doublon."""
    spec = sources_mod.source("entry_ual")
    out, seen = [], set()

    def add(mid, folder, subject):
        if isinstance(mid, str) and mid.strip() and norm_id(mid) not in seen:
            seen.add(norm_id(mid))
            out.append((mid.strip(), folder, subject if isinstance(subject, str) and subject.strip() else None))

    for folder in audit.get(spec["folders_field"]) or []:
        if not isinstance(folder, dict):
            continue
        for item in folder.get(spec["folder_items_field"]) or []:
            if isinstance(item, dict):
                add(item.get(spec["message_id_field"]), _path(folder), item.get(spec["subject_field"]))
    add(audit.get(spec["message_id_field"]), _path(audit.get(spec["parent_folder_field"])), audit.get(spec["subject_field"]))
    return out


def folders_of(audit: dict) -> list[str]:
    """Dossiers nommés par l'enregistrement : les trois endroits de parsers.sync_folders, espaces autour retirés."""
    return list(dict.fromkeys(p for p in (_path(v) for v in parsers.sync_folders(audit)) if p))


def mail_records(case: Case) -> list[dict]:
    """MailItemsAccessed de raw/entry_ual/, tous runs confondus, sans doublon (même Id)."""
    out, seen = [], set()
    for rel in case.pages("entry_ual"):
        for i, rec in tolerant_records(case, rel):
            u = ual_record(rec)
            key = u["id"] or f"{rel}#{i}"
            if key in seen or u["operation"] != "MailItemsAccessed" or not u["ts_utc"]:
                continue
            seen.add(key)
            audit = u["audit"]
            out.append({"id": key, "ts_utc": u["ts_utc"], "access": access_type(audit),
                        "messages": messages_of(audit), "folders": folders_of(audit),
                        "ip": audit.get("ClientIPAddress") or u["client_ip"], "raw_ref": f"{rel}#{i}",
                        "audit": audit, "upn": u["upn"]})
    out.sort(key=lambda r: (r["ts_utc"], r["id"]))
    return out


def _placed(ctx: account.Context, key: str, ts: str, ip: str | None, audit: dict) -> dict:
    place, attribution = ctx.judged({"kind": "ual", "item_key": key, "ts_utc": ts, "ip": ip, "record": audit})
    return {"range_id": place, "attribution": attribution}


def teams_rows(case: Case, win: activity.Interval, ctx: account.Context) -> list[dict]:
    """UserAccepted de raw/entry_ual/ dans la fenêtre, sans doublon (même Id), triés par heure.

    Ils n'entrent ni dans les mails lus ni dans trace_todo (mail_records ne lit que MailItemsAccessed).
    """
    out, seen, who = [], set(), identity.of(case)
    for rel in case.pages("entry_ual"):
        for i, rec in tolerant_records(case, rel):
            u = ual_record(rec)
            key = u["id"] or f"{rel}#{i}"
            if key in seen or u["operation"] != "UserAccepted" or not u["ts_utc"]:
                continue
            seen.add(key)
            if not win[0] <= parse_utc(u["ts_utc"]) <= win[1]:
                continue
            audit = u["audit"]
            out.append({"ts_utc": u["ts_utc"], **_placed(ctx, f"event:{key}", u["ts_utc"], u["client_ip"], audit), "ip": u["client_ip"], "conversation": identity.mentioned(parsers.conversation(audit), who.mention(audit, u["upn"])),
                        "members": "; ".join(parsers.members(audit)) or None, "item_key": f"event:{key}",
                        "raw_ref": f"{rel}#{i}"})
    out.sort(key=lambda r: (r["ts_utc"], r["item_key"]))
    return out


def in_window(records: list[dict], win: activity.Interval) -> list[dict]:
    return [r for r in records if win[0] <= parse_utc(r["ts_utc"]) <= win[1]]


# --- Message trace -----------------------------------------------------------------

def trace_records(case: Case) -> list[dict]:
    """Lignes de raw/entry_trace/, sans doublon (une page suivante peut répéter la dernière ligne)."""
    out, seen = [], set()
    for rel in case.pages("entry_trace"):
        for i, rec in tolerant_records(case, rel):
            received = iso_or_none(rec.get("Received"))
            key = (rec.get("MessageTraceId") or norm_id(rec.get("MessageId") or ""),
                   (rec.get("RecipientAddress") or "").lower(), received)
            if key in seen:
                continue
            seen.add(key)
            out.append({**rec, "received_ts_utc": received, "raw_ref": f"{rel}#{i}"})
    return out


def unread_trace(case: Case) -> dict[str, str]:
    """Pages illisibles de raw/entry_trace/, avec ou sans accord : chemin → motif."""
    out = {}
    for rel in case.pages("entry_trace"):
        try:
            page_records(case, rel)
        except UnreadableRawFile as exc:
            out[rel] = exc.reason
    return out


def trace_todo(case: Case, report: dict | None, win: activity.Interval, at: datetime, now: datetime, asked: list[str] | None = None) -> dict:
    """Ce qui reste à tracer : identifiants des Bind de la fenêtre, et intervalle par destinataire si un Sync. recipients : [(adresse, début, fin)] pour
    chaque adresse de asked, noms du lancement ; recipient_intervals : ce qui manque au compte de base, seul travail en attente
   ."""
    records = in_window(mail_records(case), win)
    traced = {norm_id(t["message_id"]) for t in (report or {}).get("traced_ids", [])}
    ids: dict[str, str] = {}
    for r in records:
        if is_access(r, "Bind"):
            for mid, *_ in r["messages"]:
                if norm_id(mid) not in traced:
                    ids.setdefault(norm_id(mid), mid)
    floor = trace_floor(now)
    recipient: list[activity.Interval] = []
    recipients: list[tuple[str, datetime, datetime]] = []
    if any(is_access(r, "Sync") for r in records) and win[1] > floor:
        base = identity.of(case).base
        for name in dict.fromkeys([base, *(asked or ())]):
            if name == identity.ID:  # un mail n'est pas reçu à un identifiant
                continue
            left = activity.subtract([(max(win[0], floor), win[1])], names.spans(names.view(report, name, case.info.upn).get("recipient_traced")))
            recipients += [(name, a, b) for a, b in left] if name in (asked or [base]) else []
            recipient = left if name == base else recipient
    return {"ids": list(ids.values()), "recipient_intervals": recipient, "recipients": recipients, "traceable": at > floor}


def pending(case: Case, cfg: Config, now: datetime | None = None, asked: list[str] | None = None) -> dict:
    """Ancre, fenêtre (None : rien à extraire), date où elle a été posée, intervalles UAL non couverts et ce qui reste à tracer. asked : noms d'un
    lancement ; searches et recipients disent alors ce qu'il demande, intervals et recipient_intervals ce qui manque au compte de base."""
    now = now or utcnow()
    f = frame(case, cfg)
    if (win := f.window) is None:
        return {"anchor": None, "window": None, "set_utc": None, "intervals": [], "searches": [], "ids": [], "recipient_intervals": [], "recipients": [], "names": asked, "traceable": False}
    report = case.read_entry()
    base = identity.of(case).base
    left = {n: activity.subtract([win], activity.covered_intervals(names.view(report, n, case.info.upn))) for n in dict.fromkeys([base, *(asked or ())])}
    return {"anchor": f.anchor, "window": win, "set_utc": f.set_utc, "intervals": left[base], "searches": names.split({n: left[n] for n in asked or [base]}),
            "names": asked, **trace_todo(case, report, win, win[1], now, asked)}


def unread_files(case: Case, found: dict[str, dict] | None = None) -> dict[str, str]:
    """Pages du point d'entrée illisibles et sans accord : ce qui reste à demander ne peut pas être connu
   . found : résultat d'integrity.check, s'il est déjà fait."""
    lost = integrity.unaccepted(case, integrity.check(case) if found is None else found)
    return {rel: reason for rel, reason in lost.items() if rel.split("/")[1] in ("entry_ual", "entry_trace")}


def has_work(p: dict) -> bool:
    """Pour les noms du lancement, ou le compte de base."""
    return bool(p["searches"]) or (p["traceable"] and bool(p["ids"] or p["recipients"]))


# --- Rubriques -------------------------------------------------------------------------

def _last_trace(report: dict | None) -> dict | None:
    extractions = (report or {}).get("extractions") or []
    return extractions[-1]["trace"] if extractions else None


def _best_trace(candidates: list[dict], who: identity.Identity) -> dict | None:
    """La ligne du destinataire visé si elle existe, sinon la première reçue."""
    if not candidates:
        return None
    mine = [c for c in candidates if who.is_account(c.get("RecipientAddress"))]
    return sorted(mine or candidates, key=lambda c: c["received_ts_utc"] or "")[0]


def _trace_fields(t: dict | None, subject: str | None = None) -> dict:
    """Colonnes tirées du message trace ; subject : objet de l'enregistrement d'audit, quand le trace n'en a pas
   ."""
    t = t or {}
    return {"received_ts_utc": t.get("received_ts_utc"), "sender": t.get("SenderAddress"),
            "recipient": t.get("RecipientAddress"), "subject": t.get("Subject") or subject, "trace_status": t.get("Status")}


def mail_rows(case: Case, win: activity.Interval, at: datetime, report: dict | None, ctx: account.Context,
              now: datetime | None = None) -> tuple[list[dict], str | None]:
    who = identity.of(case)
    records = in_window(mail_records(case), win)
    traces = trace_records(case)
    by_id: dict[str, list[dict]] = {}
    for t in traces:
        if t.get("MessageId"):
            by_id.setdefault(norm_id(t["MessageId"]), []).append(t)
    traced = {norm_id(t["message_id"]): t for t in (report or {}).get("traced_ids", [])}
    # Pages illisibles du message trace, par lancement : un message trouvé peut n'être plus que là.
    lost_trace: dict[str, list[str]] = {}
    for rel in unread_trace(case):
        lost_trace.setdefault(rel.split("/")[2], []).append(rel)
    last = _last_trace(report)
    traceable = at > trace_floor(now or utcnow())
    report_lost = case.report_lost("entry.json")  # sans lui, on ne sait pas ce qui a été demandé
    if report_lost:
        why_untraced = report_lost
    elif not traceable:
        why_untraced = OUT_OF_TRACE
    elif last and last.get("status") == "error":
        why_untraced = f"message trace en échec : {last.get('reason')}"
    else:
        why_untraced = NOT_TRACED
    rows, listed, any_sync = [], set(), False
    asked = {norm_id(mid) for r in records if is_access(r, "Bind") for mid, *_ in r["messages"]}

    def why_no_sender(key: str) -> str | None:
        """Pourquoi un message demandé à Exchange n'a pas d'expéditeur."""
        if key not in traced:
            return why_untraced
        if not traced[key]["found"]:
            return NOT_FOUND
        files = lost_trace.get(traced[key].get("run"))
        return TRACE_LOST.format(files=", ".join(files)) if files else why_untraced
    for r in records:
        # item_key : l'accès, commun à ses messages (colonne « Clé de ligne », exportée) ; row_key : la ligne,
        # pour que le filtre de l'écran choisisse un message, jamais exportée.
        base = {"read_ts_utc": r["ts_utc"], **_placed(ctx, f"event:{r['id']}", r["ts_utc"], r["ip"], r["audit"]), "ip": r["ip"], "item_key": f"event:{r['id']}", "raw_ref": r["raw_ref"],
                "row_key": f"event:{r['id']}"}
        if is_access(r, "Bind"):
            for n, (mid, folder, subject) in enumerate(r["messages"]):
                key = norm_id(mid)
                if key in listed:  # même message relu : la première lecture suffit
                    continue
                listed.add(key)
                t = _best_trace(by_id.get(key, []), who)
                rows.append({**base, "row_key": f"{base['item_key']}/{n}", "kind": READ_KIND, "folder": folder,
                             "message_id": mid, **_trace_fields(t, subject), "note": None if t else why_no_sender(key)})
        elif is_access(r, "Sync"):
            any_sync = True
            rows.append({**base, "kind": SYNC_KIND, "folder": "; ".join(r["folders"]) or None, "message_id": None,
                         **_trace_fields(None), "note": SYNC_NOTE})
        elif r["messages"]:
            # Sans type d'accès lisible, on ne dit ni lu ni synchronisé, mais une ligne par message
            #. L'expéditeur vient du message trace déjà extrait s'il
            # contient ce message ; aucune requête n'est faite pour lui, et la note le dit
            #, sauf si une lecture du même message l'a demandé.
            for n, (mid, folder, subject) in enumerate(r["messages"]):
                key = norm_id(mid)
                t = _best_trace(by_id.get(key, []), who)
                note = None if t else why_no_sender(key) if key in asked or key in traced or report_lost else NOT_ASKED
                rows.append({**base, "row_key": f"{base['item_key']}/{n}", "kind": UNKNOWN_KIND, "folder": folder,
                             "message_id": mid, **_trace_fields(t, subject), "note": note})
        else:
            rows.append({**base, "kind": UNKNOWN_KIND, "folder": "; ".join(r["folders"]) or None, "message_id": None,
                         **_trace_fields(None), "note": None})
    if any_sync:
        for t in sorted(traces, key=lambda x: x["received_ts_utc"] or ""):
            if not who.is_account(t.get("RecipientAddress")) or not t["received_ts_utc"]:
                continue
            if not win[0] <= parse_utc(t["received_ts_utc"]) <= win[1]:
                continue
            if t.get("MessageId") and norm_id(t["MessageId"]) in listed:
                continue
            if t.get("MessageId"):
                listed.add(norm_id(t["MessageId"]))
            rows.append({"kind": RECEIVED_KIND, "read_ts_utc": None, "range_id": None, "attribution": None, "ip": None, "folder": None,
                         "message_id": t.get("MessageId"), **_trace_fields(t), "note": SYNC_NOTE,
                         "item_key": f"trace:{t['raw_ref']}", "row_key": f"trace:{t['raw_ref']}", "raw_ref": t["raw_ref"]})
    mentions = {f"event:{r['id']}": m for r in records if (m := who.mention(r["audit"], r["upn"]))}
    for row in rows if mentions else ():
        row["note"] = " ; ".join(t for t in (row["note"], mentions.get(row["item_key"])) if t) or None
    notice = report_lost or (NO_EXTRACTION if not (report or {}).get("extractions") else None)
    return rows, notice


def _sorted_values(values) -> str | None:
    found = sorted({v for v in values if v})
    return ", ".join(found) or None


def _key_part(value) -> str:
    """Partie d'une clé de ligne : une valeur absente est écrite vide."""
    return "" if value is None else str(value)


def failure_key(ip, code) -> str:
    """Clé d'une ligne d'Échecs de connexion : « failure:<ip>|<code d'erreur> »."""
    return f"failure:{_key_part(ip)}|{_key_part(code)}"


def failure_rows(case: Case, at: datetime) -> list[dict]:
    """Connexions en échec antérieures à la fin de la fenêtre, groupées par IP et code d'erreur."""
    limit = to_iso(at)
    flags = {s["session_key"]: list(s["flags"] or []) for s in db.sessions(case)}
    groups: dict[tuple, list[dict]] = {}
    for s in db.signins_of(case):
        if s["success"] is False and s["ts_utc"] and s["ts_utc"] < limit:
            groups.setdefault((s["ip"], s["error_code"]), []).append(s)
    rows = []
    for (ip, code), items in groups.items():
        times = sorted(i["ts_utc"] for i in items)
        sessions = {i["session_key"] for i in items}
        rows.append({"ip": ip, "error_code": code, "count": len(items), "first_ts_utc": times[0],
                     "last_ts_utc": times[-1], "country_code": _sorted_values(i["country_code"] for i in items),
                     "asn": _sorted_values(i["asn"] for i in items),
                     "flags": sorted({f for k in sessions for f in flags.get(k, [])}), "n_sessions": len(sessions),
                     "item_key": failure_key(ip, code)})
    rows.sort(key=lambda r: (-r["count"], r["ip"] or "", r["error_code"] or ""))
    return rows


def audit_rows(case: Case, at: datetime, ctx: account.Context) -> list[dict]:
    """Audit Entra par ou sur le compte, antérieur à la fin de la fenêtre."""
    rows = [r for r in activity._query(case, "SELECT * FROM entra_audit ORDER BY ts_utc, id") if r["ts_utc"] and r["ts_utc"] < to_iso(at)]
    records = RawRecords(case) if ctx.who.previous else None

    def result(r: dict):
        """Résultat, suivi de la mention du compte : le tableau n'a pas de Détail."""
        return identity.mentioned(r["result"], ctx.who.entra_mention(records.get(r["raw_ref"]) or {})) if records else r["result"]
    return [{"ts_utc": r["ts_utc"], "range_id": r["range_id"], "attribution": r["attribution"], "activity": r["activity"], "category": r["category"], "result": result(r),
             "initiated_by": r["initiated_by"], "ip": r.get("ip"), "targets": r["targets"], "item_key": f"event:{r['id']}",
             "raw_ref": r["raw_ref"]} for r in account.placed_audit(case, rows, ctx)]


def _joined(*texts: str | None) -> str | None:
    return dated_join(" ; ", [t for t in texts if t]) or None


def view(case: Case, cfg: Config, now: datetime | None = None) -> dict:
    """Les cinq rubriques : {"anchor_utc", "window" (celle qui s'applique), "computed_window", "set_utc", "alert",
    "settable" (une fenêtre peut être posée : le dossier a une base), "sections": {nom: {"rows", "notice"}}, …}."""
    f = frame(case, cfg)
    win = f.window
    report = case.read_entry()
    hibp = leaks.view(case)
    sections = {"leaks": {"rows": hibp["rows"], "notice": hibp["notice"]}}
    # Avec ou sans lignes, quand un résultat vide ne prouve rien.
    audit_note = journals.notice(case, "mails", "entry", cfg)
    if win is None:
        for name in ("mails", "teams", "failures", "audit"):
            sections[name] = {"rows": [], "notice": NO_ANCHOR}
        sections["mails"]["notice"] = _joined(NO_ANCHOR, audit_note)
    else:
        end, ctx = win[1], account.context_of(case, cfg)
        rows, notice = mail_rows(case, win, end, report, ctx, now)
        sections["mails"] = {"rows": rows, "notice": _joined(notice, audit_note)}
        # Mention permanente de la limite, précédée de l'absence d'extraction s'il y a lieu
        # (testée directement, indépendamment de la raison des mails).
        lost = case.report_lost("entry.json")
        teams_notice = lost or (None if (report or {}).get("extractions") else NO_EXTRACTION_TEAMS)
        sections["teams"] = {"rows": teams_rows(case, win, ctx),
                             "notice": " ; ".join(t for t in (teams_notice, TEAMS_NOTE) if t)}
        sections["failures"] = {"rows": failure_rows(case, end), "notice": None}
        sections["audit"] = {"rows": audit_rows(case, end, ctx), "notice": None}
    return {"anchor_utc": to_iso(f.anchor) if f.anchor else None, "window": bounds(win), "computed_window": bounds(f.computed),
            "set_utc": f.set_utc, "alert": f.alert, "settable": case.db_path.exists(), "sections": {name: sections[name] for name in SECTIONS}, "report": report,
            "links": sources_mod.load_sources()["leak_links"], "hibp": hibp}
