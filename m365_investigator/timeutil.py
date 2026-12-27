"""Horodatages : tout est stocké en ISO 8601 UTC avec le suffixe Z, à la seconde."""

from __future__ import annotations

from datetime import datetime, timezone

ISO_FMT = "%Y-%m-%dT%H:%M:%SZ"


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def parse_utc(value: str, assume_utc: bool = True) -> datetime:
    """Lit un horodatage ISO 8601.

    Les journaux Microsoft sont en UTC. L'UAL écrit souvent ses dates sans
    fuseau (« 2026-01-05T10:00:00 ») : on les lit comme UTC. Un horodatage avec
    un autre décalage est converti en UTC.
    """
    text = value.strip()
    if text.endswith("Z") or text.endswith("z"):
        text = text[:-1] + "+00:00"
    # fromisoformat n'accepte pas plus de 6 décimales (Graph en renvoie parfois 7).
    if "." in text:
        head, _, rest = text.partition(".")
        digits = ""
        i = 0
        while i < len(rest) and rest[i].isdigit():
            digits += rest[i]
            i += 1
        text = f"{head}.{digits[:6].ljust(6, '0')}{rest[i:]}" if digits else head + rest[i:]
    dt = datetime.fromisoformat(text)
    if dt.tzinfo is None:
        if not assume_utc:
            raise ValueError(f"horodatage sans fuseau : {value!r}")
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def to_iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime(ISO_FMT)


def iso_or_none(value) -> str | None:
    if value in (None, ""):
        return None
    return to_iso(parse_utc(str(value)))


def run_iso(run: str) -> str:
    """« 20261020T120000Z » (ou avec suffixe « -2 ») en ISO 8601."""
    return to_iso(datetime.strptime(run[:16], "%Y%m%dT%H%M%SZ").replace(tzinfo=timezone.utc))


def run_order(run: str) -> tuple[str, int]:
    """Clé d'ordre d'un lancement : « 20261020T120000Z-10 » vient après « …Z-2 », et « …Z » avant les deux."""
    base, _, rank = run.partition("-")
    return base, int(rank) if rank.isdigit() else 1


def day(value: str) -> str:
    """« 12/12/2026 », en UTC."""
    return f"{parse_utc(value):%d/%m/%Y}"


def since(value: str, now: datetime | None = None) -> str:
    """« depuis 14:02 UTC », avec le jour si ce n'est pas aujourd'hui."""
    at = parse_utc(value)
    return f"depuis {'' if at.date() == (now or utcnow()).date() else f'le {at:%d/%m/%Y} à '}{at:%H:%M} UTC"


def run_ts(dt: datetime | None = None) -> str:
    """Nom de dossier d'une exécution de collecte (sans « : », interdit sous Windows)."""
    return (dt or utcnow()).strftime("%Y%m%dT%H%M%SZ")
