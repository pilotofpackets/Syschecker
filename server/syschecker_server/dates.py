"""Datum in der Oberfläche: angezeigt und eingegeben als TT.MM.JJJJ (englische Oberfläche: JJJJ-MM-TT).

Gespeichert und über die API ausgegeben wird immer JJJJ-MM-TT; angenommen werden überall beide Schreibweisen. Eigene
Felder statt des Datumsfelds von HTML, weil der Browser dort seine eigene Sprache nimmt (z. B. MM/DD/YYYY) – siehe
Makro ``datefield`` in ``_macros.html``.
"""

from __future__ import annotations

import re
from datetime import date, datetime, timezone
from email.utils import parsedate_to_datetime

from . import i18n

GERMAN, ENGLISH = "%d.%m.%Y %H:%M", "%Y-%m-%d %H:%M"
ISO_RE = re.compile(r"^\d{4}-\d{2}-\d{2}")
_GERMAN = re.compile(r"^(\d{1,2})\.(\d{1,2})\.(\d{4})(.*)$", re.S)


def day(value) -> str:
    """„2024-03-01“ (auch mit Uhrzeit dahinter) -> „01.03.2024“; alles andere bleibt, wie es ist."""
    v = str(value or "")
    return f"{v[8:10]}.{v[5:7]}.{v[:4]}" if ISO_RE.match(v) else v


def moment(when: datetime) -> str:
    """Datum mit Uhrzeit in der eingestellten Sprache: „28.12.2026 14:05“."""
    return when.strftime(ENGLISH if i18n.current() == "en" else GERMAN)


def unix(text) -> int | None:
    """Zeitpunkt aus einem HTTP-Kopf („Tue, 10 Nov 2026 10:00:00 GMT“) oder ISO-Text (ohne Zone = UTC); sonst None."""
    t = str(text or "").strip()
    for parse in (parsedate_to_datetime, datetime.fromisoformat):
        try:
            d = parse(t)
            return int((d if d.tzinfo else d.replace(tzinfo=timezone.utc)).timestamp())
        except (ValueError, TypeError, IndexError):
            continue
    return None


def local_day(value) -> str:
    """Wie ``day``, aber in der eingestellten Sprache (für Dateien und Berichte)."""
    return day_iso(value) if i18n.current() == "en" else day(value)


def day_iso(value) -> str:
    v = str(value or "")
    return v[:10] if ISO_RE.match(v) else v


def _iso(text: str) -> str:
    m = _GERMAN.match(text.strip())
    return f"{m[3]}-{int(m[2]):02d}-{int(m[1]):02d}{m[4]}" if m else text.strip()


def in_text(text: str) -> str:
    """Meldungen anderer Programme: „2026-12-17 03:05“ mitten im Satz -> „17.12.2026 03:05“ (Namen und IDs bleiben)."""
    return re.sub(r"(?<![\w/:-])(\d{4})-(\d\d)-(\d\d)(?= \d\d:\d\d)", r"\3.\2.\1", text)


def parse_day(text: str) -> str:
    """TT.MM.JJJJ oder JJJJ-MM-TT -> JJJJ-MM-TT; ValueError bei allem anderen."""
    v = _iso(text)
    if not re.fullmatch(r"\d{4}-\d{2}-\d{2}", v):
        raise ValueError(f"Datum {text!r}: TT.MM.JJJJ oder JJJJ-MM-TT")
    try:
        return date.fromisoformat(v).isoformat()
    except ValueError:
        raise ValueError(f"Datum {text!r} gibt es nicht") from None


def parse_moment(text: str) -> datetime:
    """Tag mit Uhrzeit: „01.03.2024 18:30“ oder „2024-03-01T18:30“ (ohne Zeitzone); sonst ValueError."""
    v = _iso(text)
    if not re.fullmatch(r"\d{4}-\d{2}-\d{2}[T ]+\d{2}:\d{2}(:\d{2})?", v):
        raise ValueError("Tag und Uhrzeit als TT.MM.JJJJ HH:MM angeben")
    return datetime.fromisoformat(re.sub(r"[T ]+", "T", v))
