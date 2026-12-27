"""Pré-marquage des sessions et des connexions : règles YAML compilées en SQL DuckDB.

Chaque règle (rules/sessions/*.yaml) a un `type` qui choisit un gabarit SQL, et
des paramètres (champ, seuils) qui le remplissent. Le SQL produit renvoie les
session_key à marquer ; elles vont dans session_flags. Les règles de SIGNIN_TYPES
marquent des connexions : leur SQL renvoie des raw_ref, qui vont dans signin_flags,
et la session de chacune est marquée aussi. Une règle
de type reference n'a pas de SQL : lookups.signin_labels dit ce que les fichiers de référence
donnent pour chaque connexion. Les noms de champs sont
contrôlés contre la liste des colonnes de signins et les seuils doivent être
numériques : un YAML ne peut pas injecter de SQL.

Les horodatages sont stockés en texte ISO (« 2026-01-05T10:00:00Z ») ; strptime
les convertit en TIMESTAMP pour les calculs d'écart.
"""

from __future__ import annotations

import json
import re
from collections.abc import Callable
from functools import lru_cache
from pathlib import Path

import duckdb
import yaml

from . import lookups, words
from .normalize import SIGNIN_COLUMNS

RULES_DIR = Path(__file__).parent / "rules" / "sessions"
LABELS = Path(__file__).parent / "web" / "static" / "commun" / "labels.json"
TS = "strptime(ts_utc, '%Y-%m-%dT%H:%M:%SZ')"

NOT_EXTRACTED = "aucune activité extraite"
SIGNIN_TYPES = {"value_in", "non_empty", "mfa_denied", "mfa_after"}
RISK = "microsoft_risk"
SIGNIN_RULES = ("ropc", "device_code", RISK, "mfa_denied", "mfa_after_denial")


class RuleError(Exception):
    pass


def load_rules(rules_dir: Path = RULES_DIR) -> list[dict]:
    rules = []
    for path in sorted(Path(rules_dir).glob("*.yaml")):
        with open(path, encoding="utf-8") as fh:
            rule = yaml.safe_load(fh)
        rule["_file"] = path.name
        rules.append(rule)
    return rules


def _field(rule: dict, key: str = "field") -> str:
    name = rule.get(key)
    if name not in SIGNIN_COLUMNS:
        raise RuleError(f"{rule.get('id')} : champ inconnu {name!r}")
    return name


def _num(rule: dict, key: str) -> float:
    value = rule.get(key)
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise RuleError(f"{rule.get('id')} : {key} doit être un nombre")
    return value


def _text(value) -> str:
    return "'" + str(value).replace("'", "''") + "'"


def compile_rule(rule: dict) -> str:
    """SQL qui renvoie une colonne session_key, une ligne par session marquée ; raw_ref pour un type de SIGNIN_TYPES."""
    kind = rule.get("type")
    if kind == "rare_value":
        f = _field(rule)
        pct = _num(rule, "max_share_percent")
        # Comparaison en entiers (n * 100 < pct * total) pour éviter les arrondis
        # flottants : 1 session sur 10 vaut exactement 10 %, donc ne déclenche pas.
        return f"""
        WITH per AS (SELECT DISTINCT session_key, {f} AS v FROM signins WHERE {f} IS NOT NULL),
             share AS (SELECT p.v, count(DISTINCT p.session_key) AS k, (SELECT count(DISTINCT session_key) FROM signins) AS n FROM per p GROUP BY p.v)
        SELECT DISTINCT p.session_key FROM per p JOIN share s USING (v)
        WHERE s.k * 100 < {pct} * s.n
        """
    if kind == "impossible_travel":
        f = _field(rule)
        gap = int(_num(rule, "max_gap_minutes") * 60)
        # lag() donne la connexion réussie précédente : toutes sont du compte, sous une adresse ou l'autre.
        return f"""
        WITH s AS (SELECT session_key, event_id, {f} AS v, {TS} AS t
                   FROM signins WHERE success AND {f} IS NOT NULL),
             o AS (SELECT *, lag(v) OVER w AS pv, lag(t) OVER w AS pt, lag(session_key) OVER w AS psk
                   FROM s WINDOW w AS (ORDER BY t, event_id)),
             hit AS (SELECT session_key, psk FROM o
                     WHERE pv IS NOT NULL AND pv <> v AND date_diff('second', pt, t) < {gap})
        SELECT session_key FROM hit UNION SELECT psk FROM hit
        """
    if kind == "burst":
        g = _field(rule, "group_by")
        n = int(_num(rule, "min_count"))
        win = int(_num(rule, "window_minutes") * 60)
        # Pour chaque échec, on compte les échecs de la même IP dans [t, t + 1 h[.
        # Les horodatages sont à la seconde : [t, t + 3599 s] couvre « moins d'une heure ».
        return f"""
        WITH f AS (SELECT session_key, {g} AS g, {TS} AS t FROM signins
                   WHERE success = false AND {g} IS NOT NULL),
             w AS (SELECT g, t AS start,
                          count(*) OVER (PARTITION BY g ORDER BY t
                                         RANGE BETWEEN CURRENT ROW AND INTERVAL {win - 1} SECOND FOLLOWING) AS n
                   FROM f),
             b AS (SELECT DISTINCT g, start FROM w WHERE n >= {n})
        SELECT DISTINCT f.session_key FROM f JOIN b
          ON f.g = b.g AND f.t >= b.start AND f.t < b.start + INTERVAL {win} SECOND
        """
    if kind == "value_in":
        found = [f"{_field({'id': rule.get('id'), 'field': f})} IN ({', '.join(_text(v) for v in values)})"
                 for f, values in (rule.get("fields") or {}).items()]
        if not found:
            raise RuleError(f"{rule.get('id')} : fields est vide")
        return f"SELECT raw_ref FROM signins WHERE {' OR '.join(found)}"
    if kind == "non_empty":
        return f"SELECT raw_ref FROM signins WHERE len({_field(rule)}) > 0"
    if kind == "mfa_denied":
        n = int(_num(rule, "min_no_answer"))
        win = int(_num(rule, "window_minutes") * 60)
        # Comme « burst », mais une connexion compte autant de fois qu'elle a de notifications sans réponse.
        return f"""
        WITH s AS (SELECT raw_ref, mfa_declined AS declined, mfa_no_answer AS n, {TS} AS t FROM signins
                   WHERE mfa_declined > 0 OR mfa_no_answer > 0),
             w AS (SELECT t AS start, sum(n) OVER (ORDER BY t RANGE BETWEEN CURRENT ROW AND INTERVAL {win - 1} SECOND FOLLOWING) AS total
                   FROM s WHERE n > 0),
             b AS (SELECT DISTINCT start FROM w WHERE total >= {n})
        SELECT raw_ref FROM s WHERE declined > 0
        UNION SELECT s.raw_ref FROM s JOIN b ON s.n > 0 AND s.t >= b.start AND s.t < b.start + INTERVAL {win} SECOND
        """
    if kind == "mfa_after":
        win = int(_num(rule, "window_minutes") * 60)
        # Bornes comprises : la connexion refusée elle-même, si la MFA y a ensuite été validée.
        return f"""
        WITH d AS (SELECT DISTINCT {TS} AS t FROM signins JOIN signin_flags USING (raw_ref) WHERE rule_id = {_text(rule.get("after"))}),
             p AS (SELECT raw_ref, {TS} AS t FROM signins WHERE success AND mfa_passed > 0)
        SELECT DISTINCT p.raw_ref FROM p JOIN d ON p.t >= d.t AND p.t <= d.t + INTERVAL {win} SECOND
        """
    raise RuleError(f"{rule.get('id')} : type de règle inconnu {kind!r}")


def signin_labels(rules: list[str], risks: list[str] | None) -> list[str]:
    """Étiquettes d'une connexion : règles levées, puis « microsoft_risk:<type> » pour chaque type de risque, en dernier."""
    return [r for r in rules if r != RISK] + ([f"{RISK}:{t}" for t in risks or []] if RISK in rules else [])


@lru_cache(maxsize=1)
def _risk_texts() -> dict[str, str]:
    return json.loads(LABELS.read_text(encoding="utf-8"))["RISK_LABELS"]


def reference_text(label: str) -> str:
    """Nom français d'une étiquette, avec tout son détail ; l'écran n'écrit que trois noms de VPN."""
    from . import countries  # countries importe db, qui importe ce module

    rule, _, detail = label.partition(":")
    if rule == lookups.COUNTRY:
        detail = ", ".join(countries.names().get(c, c) for c in detail.split(", "))
    return f"{words.label(rule)} : {detail}" if detail else words.label(rule)


def written(labels: list[str]) -> list[str]:
    """Étiquettes d'un CSV : en toutes lettres, un risque de Microsoft dans sa valeur."""
    return [reference_text(f) for f in labels]


def shown(labels: list[str]) -> list[str]:
    """Étiquettes telles que l'écran les écrit : une seule pour tous les types de risque."""
    risks = [f.removeprefix(f"{RISK}:") for f in labels if f.startswith(f"{RISK}:")]
    return (written([f for f in labels if not f.startswith(f"{RISK}:")])
            + ([f"{words.label(RISK)} : {', '.join(_risk_texts().get(t, t) for t in risks)}"] if risks else []))


def rule_text(rule_id: str) -> str:
    """Nom d'une règle dans une phrase."""
    return words.label(rule_id)


def reason_said(reason: str) -> str:
    """Raison d'une règle non évaluée ; une base écrite par une version précédente y a gardé un chemin du poste."""
    return re.sub(r" \(blacklists_dir = .*\)$", "", reason, flags=re.DOTALL)


NetworkRule = Callable[[dict], tuple[set[str], str | None]]


def run_rules(con: duckdb.DuckDBPyConnection, rules_dir: Path = RULES_DIR, network_rule: NetworkRule = lambda rule: (set(), NOT_EXTRACTED),
              hits: dict[str, dict[str, tuple[str, list[str]]]] | None = None, gaps: dict[str, str] | None = None) -> None:
    """Remplit session_flags, signin_flags et detection_runs (tables déjà créées). network_rule : sessions que marque une règle unknown_network,
    et pourquoi elle n'est pas évaluée. hits : ce que les fichiers de référence disent des connexions (lookups.signin_labels) ; gaps : {règle ou
    champ de signins: raison} de ce qui n'a pas pu être lu. Une règle non évaluée garde les étiquettes des valeurs déjà lues."""
    hits, gaps = hits or {}, gaps or {}
    for rule in sorted(load_rules(rules_dir), key=lambda r: "after" in r):  # une règle qui en suit une autre vient après
        rid, label = rule.get("id"), rule.get("label")
        why, marks = gaps.get(rid) or gaps.get(rule.get("field")), []
        if rule.get("type") == "unknown_network":
            found, why = network_rule(rule)
            marks = [(k, rid, None) for k in sorted(found)]
        elif rule.get("type") == "reference":
            marks = _reference_marks(con, hits.get(rid) or {})
        else:
            sql = compile_rule(rule)
            if rule["type"] in SIGNIN_TYPES:
                con.execute(f"INSERT INTO signin_flags SELECT raw_ref, ?, NULL FROM ({sql})", [rid])
                sql = f"SELECT session_key FROM signins JOIN signin_flags USING (raw_ref) WHERE rule_id = {_text(rid)}"
            marks = [(k, rid, None) for k in sorted({r[0] for r in con.execute(sql).fetchall() if r[0] is not None})]
        if marks:
            con.executemany("INSERT INTO session_flags VALUES (?, ?, ?)", marks)
        con.execute("INSERT INTO detection_runs (rule_id, label, status, reason, n_sessions) VALUES (?, ?, ?, ?, ?)",
                    [rid, label, "skipped" if why else "evaluated", why, len({m[0] for m in marks})])


def _reference_marks(con: duckdb.DuckDBPyConnection, hits: dict[str, tuple[str, list[str]]]) -> list[tuple[str, str, str | None]]:
    """Écrit les étiquettes des connexions ; rend celles des sessions, chacune avec le détail de toutes ses connexions, sans répétition."""
    if not hits:
        return []
    con.executemany("INSERT INTO signin_flags VALUES (?, ?, ?)", [(ref, label, ", ".join(parts) or None) for ref, (label, parts) in hits.items()])
    merged: dict[tuple[str, str], dict[str, None]] = {}
    for ref, key in con.execute("SELECT raw_ref, session_key FROM signins ORDER BY ts_utc, raw_ref").fetchall():
        if ref in hits:
            merged.setdefault((key, hits[ref][0]), {}).update(dict.fromkeys(hits[ref][1]))
    return [(key, label, ", ".join(parts) or None) for (key, label), parts in merged.items()]
