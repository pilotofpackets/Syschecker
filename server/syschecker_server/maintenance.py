"""Wartungsmodus pro Host: während geplanter Arbeiten keine Meldungen (offline, Zustand, Jobs, …).

Der Modus endet automatisch zur eingestellten Zeit. Zustandsprobleme, die während der Wartung entstehen und danach
noch bestehen, werden nach dem Ende ganz normal gemeldet; ein Host, der dann noch offline ist, ebenfalls.
"""

from __future__ import annotations

import time

from .db import Database, now

MAX_HOURS = 24 * 14


def active(host: dict | None, at: float | None = None) -> bool:
    return bool(host) and (host.get("maintenance_until") or 0) > (at or time.time())


def active_id(db: Database, host_id: str | None, at: float | None = None) -> bool:
    if not host_id:
        return False
    row = db.one("SELECT maintenance_until FROM hosts WHERE id = ?", (host_id,))
    return active(row, at)


def start(db: Database, host_id: str, minutes: int, reason: str, who: str) -> int:
    minutes = int(minutes)
    if not 1 <= minutes <= MAX_HOURS * 60:
        raise ValueError(f"Dauer 1 min bis {MAX_HOURS // 24} Tage")
    until = now() + minutes * 60
    db.execute("UPDATE hosts SET maintenance_until = ?, maintenance_reason = ?, maintenance_by = ? WHERE id = ?",
               (until, (reason or "").strip()[:200], who, host_id))
    return until


def stop(db: Database, host_id: str) -> None:
    db.execute("UPDATE hosts SET maintenance_until = NULL, maintenance_reason = NULL, maintenance_by = NULL "
               "WHERE id = ?", (host_id,))


def parse_duration(text: str) -> int:
    """'90' / '90m' / '2h' / '1d' -> Minuten."""
    t = (text or "").strip().lower().replace(" ", "")
    try:
        if t.endswith("d"):
            return int(float(t[:-1]) * 1440)
        if t.endswith("h"):
            return int(float(t[:-1].replace(",", ".")) * 60)
        return int(t.rstrip("m"))
    except ValueError:
        raise ValueError("Dauer z. B. 90, 2h oder 1d") from None


def group_action(db: Database, group: dict, who: str, action: str, duration: str = "2h", reason: str = "") -> list[dict]:
    """Wartungsmodus für alle Hosts einer Gruppe starten (action != "stop") oder beenden – beschränkt auf die
    Hosts, die ``who`` steuern darf. ValueError bei ungültiger Dauer. Liefert die betroffenen Hosts."""
    from .groups import members
    from .permissions import allowed_hosts
    hosts = allowed_hosts(db, who, members(db, group))
    minutes = parse_duration(duration)
    for h in hosts:
        if action == "stop":
            stop(db, h["id"])
        else:
            start(db, h["id"], minutes, reason, who)
    return hosts
