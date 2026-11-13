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
from contextvars import ContextVar
from datetime import datetime, tzinfo
from functools import lru_cache
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError, available_timezones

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
    browser = zone(request.cookies.get(COOKIE, "")) if hasattr(request, "cookies") else None
    return browser or server_zone(db)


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


def label(tz: tzinfo | None = None) -> str:
    """„Europe/Berlin (CEST)“ – Name und aktuelle Abkürzung."""
    tz = tz or current()
    key = getattr(tz, "key", None) or str(tz)
    abbr = datetime.now(tz).strftime("%Z")
    return f"{key} ({abbr})" if abbr and abbr != key else key
