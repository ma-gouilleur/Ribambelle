"""Timeline unifiée : un seul fil chronologique sur toute la période du dossier.

Sources, une case de filtre chacune : les sessions (une ligne par session, à sa
première connexion), l'audit Entra, l'historique de persistance de l'UAL, l'effacement des traces,
l'activité extraite (avec son attribution), les mails lus du point d'entrée, et
les éléments d'état datés de la vue Compte. Un élément d'état sans date n'y
entre pas.

Un même événement n'apparaît qu'une fois, identifié par event:<Id> (la clé de
account.py) : ses sources s'additionnent sur la ligne. Le niveau suit le verdict
de l'analyste, puis le pré-marquage ; il est recalculé à chaque lecture, comme
les plages, et rien n'est stocké.
"""

from __future__ import annotations

from collections import Counter

from . import account, activity, activity_parsers, db, entry, identity, security, session_trail
from .case import Case
from .config import Config
from .details import join, labelled
from .raw_records import RawRecords

SOURCES = ("session", "entra_audit", "ual_persistence", "ual_tenant", "activity", "entry_mail", "state")
LEVELS = ("malveillant", "pré-marqué", "autre")
COLUMNS = ["ts_utc", "level", "range_id", "sources", "operation", "detail", "ip", "country_code", "asn", "actor",
           "flags", "malicious", "attribution", "session_key", "item_key", "raw_ref"]


def level(malicious: bool | None, flags: list[str]) -> str:
    """Malveillant : verdict vrai. Pré-marqué : un badge et aucun verdict. Autre : le reste, verdict faux compris."""
    if malicious is True:
        return "malveillant"
    if malicious is None and flags:
        return "pré-marqué"
    return "autre"


def _top(signins: list[dict], col: str) -> str | None:
    """Valeur la plus fréquente ; à égalité, la première apparue puis l'ordre alphabétique (comme la vue sessions)."""
    counts = Counter(s[col] for s in signins if s[col])
    if not counts:
        return None
    first = {}
    for s in signins:
        if s[col] and s[col] not in first:
            first[s[col]] = s["ts_utc"] or ""
    return min(counts, key=lambda v: (-counts[v], first[v], v))


def _session_rows(case: Case) -> list[dict]:
    by_session: dict[str, list[dict]] = {}
    for s in db.signins_of(case):
        by_session.setdefault(s["session_key"], []).append(s)
    rows = []
    for s in session_trail.with_late(case, db.sessions(case)):
        signins = by_session.get(s["session_key"], [])
        failures = sum(1 for x in signins if x["success"] is False)
        detail = f"{s['n_signins']} connexion(s), {failures} échec(s)" + (" ; pseudo-session" if s["is_pseudo"] else "")
        country = s["countries"]  # tous les pays de la session, égalités comprises
        asn_tie = _top(signins, "asn_tie")
        asn = _top(signins, "asn") or db.tie_display(asn_tie)
        rows.append({"ts_utc": s["first_ts_utc"], "sources": ["session"], "operation": "session", "detail": detail,
                     "ip": s["top_ip"], "country_code": country, "asn": asn, "actor": s["upn"],
                     "flags": list(s["flags"] or []), "malicious": s["malicious"], "attribution": None,
                     "session_key": s["session_key"], "item_key": f"session:{s['session_key']}", "raw_ref": None,
                     "range_id": None, "n_signins": s["n_signins"]})
    return rows


def _event(source: str, key: str, ts: str | None, operation, detail, ip=None, actor=None, raw_ref=None, **extra) -> dict:
    return {"ts_utc": ts, "sources": [source], "operation": operation, "detail": detail, "ip": ip,
            "country_code": None, "asn": None, "actor": actor, "flags": [], "malicious": None,
            "attribution": extra.get("attribution"), "session_key": None, "item_key": key, "raw_ref": raw_ref,
            "range_id": extra.get("range_id"), "detail_full": extra.get("detail_full")}


def view(case: Case, cfg: Config, sources: list[str] | None = None, levels: list[str] | None = None) -> dict:
    """{"ranges", "rows"} : lignes triées, filtrées sur les sources et les niveaux demandés (tous par défaut)."""
    sections, same, ctx = account.sections_and_context(case, cfg)
    account_rows = [r for name in account.SECTIONS for r in sections[name]["rows"]]
    flags = {r["item_key"]: r["flags"] for r in account_rows}
    without_domains = {r["item_key"] for r in account_rows if r.get("without_domains")}
    methods = {r["item_key"]: r["method"] for r in sections["securite"]["rows"] if r["method"]}  # même phrase que dans la section
    # Coupure de l'audit, licence retirée : le nom de la commande n'en dit rien.
    named = {r["item_key"]: join(" ; ", (r["category"], r["detail"])) for r in sections["securite"]["rows"] if r["named_in_timeline"]}
    details = {r["item_key"]: r["detail"] for r in sections["persistance"]["rows"] if activity_parsers.same_command(r["operation"]) == "remove-inboxrule"}  # renvoi à sa création
    verdicts = account.verdicts(case, same)

    rows: dict[str, dict] = {}
    # Ce que « Plage » et « Attribution » d'une ligne lisent, par item_key : la première source qui l'apporte. Calculées après la fusion ;
    # une ligne de l'activité extraite les a déjà, par la même règle.
    hints: dict[str, dict] = {}

    def add(row: dict, hint: dict | None = None) -> None:
        # Le même événement reçu des deux journaux est une seule ligne, sous la clé de l'audit Entra.
        row["item_key"] = same.get(row["item_key"], row["item_key"])
        if hint is not None and hints.setdefault(row["item_key"], hint).get("ip") is None:
            hints[row["item_key"]]["ip"] = hint.get("ip")
        current = rows.get(row["item_key"])
        if current is None:
            rows[row["item_key"]] = row
            return
        current["sources"] = sorted(set(current["sources"]) | set(row["sources"]), key=SOURCES.index)
        for col in ("attribution", "range_id", "ip", "actor", "raw_ref", "ts_utc"):
            if current.get(col) is None and row.get(col) is not None:
                current[col] = row[col]

    for row in _session_rows(case):
        add(row)
    raw = RawRecords(case)
    for r in activity._query(case, "SELECT * FROM entra_audit ORDER BY ts_utc, id"):
        pieces = [r["category"],
                  labelled(f"résultat : {r['result']}", "Résultat", r["result"]) if r["result"] else None,
                  security.target_part(r["targets"])]
        whole = None
        # Consentement : ses permissions, comme dans 4 Compte.
        if r["activity"] in account.CONSENT_ACTIVITIES and (consent := account.consent_values(raw.get(r["raw_ref"]) or {})):
            shown, cut = account.permissions_parts(consent)
            whole = join(" ; ", [*pieces, cut]) if cut else None
            pieces.append(shown)
        said = ctx.who.entra_mention(raw.get(r["raw_ref"]) or {}) if ctx.who.previous else None
        pieces += [methods.get(f"event:{r['id']}"), named.get(f"event:{r['id']}")]
        if said and said not in str(named.get(f"event:{r['id']}") or ""):
            pieces.append(said)
            whole = join(" ; ", [whole, said]) if whole else None
        detail = join(" ; ", pieces)
        add(_event("entra_audit", f"event:{r['id']}", r["ts_utc"], r["activity"], detail or None, r.get("ip"),
                   actor=r["initiated_by"], raw_ref=r["raw_ref"], detail_full=whole),
            {"kind": "entra_audit", "ip": r.get("ip"), "record": raw.get(r["raw_ref"]) or {}})
    searched = account._ual_history(case)
    for e in (*searched, *account.audit_found_elsewhere(case, searched)):
        for source in e["sources"]:
            add(_event(source, e["item_key"], e["ts_utc"], e["operation"], named.get(e["item_key"]) or details.get(e["item_key"], e["detail"]), e["ip"], e["actor"],
                       e["raw_ref"]), {"kind": "ual", "ip": e["ip"], "record": e["record"]})
    for r in activity.timeline(case, cfg, ctx)["rows"]:
        key = f"event:{r['event_id'] or r['raw_ref']}"
        add(_event("activity", key, r["ts_utc"], r["operation"], named.get(key) or r["detail"], r["ip"], r["upn"], r["raw_ref"],
                   attribution=r["attribution"], range_id=r["range_id"]))
    win = entry.frame(case, cfg).window
    if win is not None:
        for rec in entry.in_window(entry.mail_records(case), win):
            add(_event("entry_mail", f"event:{rec['id']}", rec["ts_utc"], "MailItemsAccessed",
                       identity.mentioned(activity_parsers.detail("MailItemsAccessed", rec["audit"]), ctx.who.mention(rec["audit"], rec["upn"])),
                       rec["ip"], rec["upn"] or case.info.upn, rec["raw_ref"]),
                {"kind": "ual", "ip": rec["ip"], "record": rec["audit"]})
    for r in account_rows:
        if r["photo"] is not None and r["ts_utc"]:  # élément d'état daté : méthode MFA, attribution, appareil
            add(_event("state", r["item_key"], r["ts_utc"], f"{r['category']} : {r['operation']}", r["detail"],
                       actor=r["actor"], raw_ref=r["raw_ref"]), {"kind": "state"})
    for e in account.entra_timeline_items(case):  # création du compte, dernier changement de mot de passe
        add(_event("state", e["item_key"], e["ts_utc"], e["operation"], e["detail"], raw_ref=e["raw_ref"]),
            {"kind": "state"})

    out = []
    for row in rows.values():
        if row["session_key"] is None:  # événement : verdict et badges de la vue Compte
            row["malicious"] = verdicts.get(row["item_key"])
            row["flags"] = list(flags.get(row["item_key"], []))
            if row["item_key"] in without_domains:
                row["without_domains"] = True
            if again := ctx.evidence.twins.get(row["item_key"]):  # reçu des deux journaux : chacun a son enregistrement
                row["refs"] = list(dict.fromkeys([row["raw_ref"], again["raw_ref"]]))
            if row["range_id"] is None and row["attribution"] is None:  # 4 Activité ne l'a pas : la même règle que 4 Compte
                row["range_id"], row["attribution"] = ctx.judged({**(hints.get(row["item_key"]) or {}), "item_key": row["item_key"], "ts_utc": row["ts_utc"]})
        else:
            row["range_id"] = ctx.place_of({"ts_utc": row["ts_utc"]})
        row["level"] = level(row["malicious"], row["flags"])
        if sources is not None and not set(row["sources"]) & set(sources):
            continue
        if levels is not None and row["level"] not in levels:
            continue
        out.append(row)
    out.sort(key=lambda r: (r["ts_utc"] or "", r["item_key"]))
    return {"ranges": [r.as_dict() for r in ctx.ranges], "rows": out}
