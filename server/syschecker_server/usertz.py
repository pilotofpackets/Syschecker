"""Zeitzone für die Anzeige: Zeiten erscheinen in der Zeitzone des angemeldeten Benutzers.

Reihenfolge je Anfrage:

1. im Konto eingestellt (*Konto → Zeitzone*, z. B. ``Europe/Berlin`` = MEZ/MESZ bzw. CET/CEST),
2. sonst „automatisch“: die Zeitzone des Browsers (Cookie ``syschecker_tz``, setzt base.html per JavaScript),
3. sonst die Zeitzone des Servers (*Zeitpläne*, Einstellung ``timezone``, Standard Europe/Berlin).

Gespeichert wird immer UTC (Unix-Zeit); umgerechnet wird nur beim Anzeigen (Filter ``dt``, Downloads). Wann
Wartungsfenster und Zeitpläne laufen, bestimmt weiterhin die Zeitzone des Servers.
"""

from __future__ import annotations

import re
import time
from contextvars import ContextVar
from datetime import datetime, tzinfo
from functools import lru_cache
from urllib.parse import unquote
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError, available_timezones

from . import dates

COOKIE = "syschecker_tz"
NAME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_+-]*(/[A-Za-z0-9_+-]+){0,2}$")
_tz: ContextVar[tzinfo | None] = ContextVar("syschecker_tz", default=None)
_server: list[tzinfo] = []          # Zeitzone des Servers (beim Start und bei Änderung gesetzt)


@lru_cache(maxsize=512)
def zone(name: str | None) -> ZoneInfo | None:
    """ZoneInfo zu einem IANA-Namen oder None (leer/unbekannt)."""
    name = str(name or "").strip()
    if not name or len(name) > 64 or not NAME_RE.match(name):
        return None
    try:
        return ZoneInfo(name)
    except (ZoneInfoNotFoundError, ValueError, OSError):
        return None


def valid(name: str) -> bool:
    return zone(name) is not None


@lru_cache(maxsize=1)
def names() -> list[str]:
    """Auswahl fürs Konto: alle Zonen der Form Kontinent/Stadt plus UTC."""
    return ["UTC"] + sorted(n for n in available_timezones() if "/" in n and not n.startswith(("Etc/", "SystemV/")))


def server_zone(db=None) -> tzinfo:
    if db is not None:
        from .scheduling import timezone
        return timezone(db)
    return _server[0] if _server else ZoneInfo("UTC")


def set_server_zone(tz: tzinfo) -> None:
    _server[:] = [tz]


def resolve(request, user: dict | None = None) -> tzinfo:
    db = getattr(getattr(request, "app", None), "state", None)
    db = getattr(db, "db", None)
    own = zone((user or {}).get("timezone"))
    if own:
        return own
    return browser_zone(request) or server_zone(db)


def browser_zone(request) -> ZoneInfo | None:
    """Zeitzone des Browsers aus dem Cookie; das Skript in base.html schreibt den Namen kodiert (Europe%2FBerlin)."""
    return zone(unquote(request.cookies.get(COOKIE, ""))) if hasattr(request, "cookies") else None


def remember(request, user: dict | None) -> tzinfo:
    """Zeitzone für diese Anfrage festhalten (wird mit der Sprache bei der Anmeldung gesetzt)."""
    tz = resolve(request, user)
    try:
        request.state.tz = tz
    except AttributeError:
        pass
    _tz.set(tz)
    return tz


def of(request) -> tzinfo:
    """Zeitzone einer Anfrage nach der Anmeldung (request.state.tz), sonst neu bestimmt."""
    tz = getattr(getattr(request, "state", None), "tz", None)
    return tz or resolve(request, getattr(getattr(request, "state", None), "user", None))


def set_current(tz: tzinfo | None):
    return _tz.set(tz)


def reset(token) -> None:
    _tz.reset(token)


def current() -> tzinfo:
    """Zeitzone der laufenden Anfrage; außerhalb einer Anfrage die des Servers."""
    return _tz.get() or server_zone()


def local(ts: int | float, tz: tzinfo | None = None) -> datetime:
    return datetime.fromtimestamp(ts, tz or current())


def fmt(ts: int | float | None, pattern: str = "%d.%m.%Y %H:%M", tz: tzinfo | None = None, empty: str = "–") -> str:
    return local(ts, tz).strftime(pattern) if ts else empty


STAMP_RE = re.compile(r"^@(\d{9,11})(d?) ")
LEGACY_TIME_RE = re.compile(r"^(\d\d):(\d\d):(\d\d) ")
LEGACY_DATE_RE = re.compile(r"^(\d\d)\.(\d\d)\. (\d\d):(\d\d) ")


def stamp(with_date: bool = False) -> str:
    """Anfang einer Protokollzeile: Zeitpunkt in UTC (Unix-Zeit) – erst die Anzeige rechnet in die Zeitzone des
    Benutzers um (``log_text``). ``with_date``: Anzeige mit Datum („13.11.2026 19:16“), sonst nur Uhrzeit."""
    return f"@{int(time.time())}{'d' if with_date else ''} "


def log_text(text: str | None, ref_ts: int | float | None = None, tz: tzinfo | None = None) -> str:
    """Protokoll für die Anzeige: „@<Unix-Zeit> …“ wird zur Uhrzeit in der Zeitzone des Benutzers. Ältere Zeilen
    („19:16:42 …“) wurden in der Zeitzone des Server-Prozesses geschrieben; sie werden um den Unterschied zur
    Zeitzone des Benutzers verschoben (Stichtag ``ref_ts``, z. B. Anlage des Bauplans)."""
    if not text:
        return text or ""
    tz = tz or current()
    ref = ref_ts or time.time()
    try:
        here = datetime.fromtimestamp(ref).astimezone()
        delta = datetime.fromtimestamp(ref, tz).utcoffset() - here.utcoffset()
    except (OverflowError, OSError, ValueError):
        delta = None
    out = []
    for line in text.split("\n"):
        m = STAMP_RE.match(line)
        if m:
            when = datetime.fromtimestamp(int(m.group(1)), tz)
            line = (dates.moment(when) if m.group(2) else when.strftime("%H:%M:%S")) + " " + line[m.end():]
        elif delta is not None:
            m = LEGACY_TIME_RE.match(line) if delta else None
            d = LEGACY_DATE_RE.match(line) if not m else None
            try:
                if m:
                    t = datetime(2000, 1, 1, int(m.group(1)), int(m.group(2)), int(m.group(3))) + delta
                    line = t.strftime("%H:%M:%S") + " " + line[m.end():]
                elif d:
                    t = datetime(here.year, int(d.group(2)), int(d.group(1)), int(d.group(3)), int(d.group(4))) + delta
                    line = dates.moment(t) + " " + line[d.end():]
            except ValueError:
                pass
        out.append(line)
    return "\n".join(out)


def label(tz: tzinfo | None = None) -> str:
    """„Europe/Berlin (CEST)“ – Name und aktuelle Abkürzung."""
    tz = tz or current()
    key = getattr(tz, "key", None) or str(tz)
    abbr = datetime.now(tz).strftime("%Z")
    return f"{key} ({abbr})" if abbr and abbr != key else key
