"""Cron-Zeitpläne prüfen und lesbar beschreiben."""

from __future__ import annotations

import re

SPECIAL = {"@reboot": "beim Systemstart", "@yearly": "jährlich", "@annually": "jährlich", "@monthly": "monatlich",
           "@weekly": "wöchentlich", "@daily": "täglich", "@midnight": "täglich 00:00", "@hourly": "stündlich"}
FIELD_RE = re.compile(r"^[0-9A-Za-z*/,\-]+$")
DAYS = {"0": "So", "1": "Mo", "2": "Di", "3": "Mi", "4": "Do", "5": "Fr", "6": "Sa", "7": "So",
        "sun": "So", "mon": "Mo", "tue": "Di", "wed": "Mi", "thu": "Do", "fri": "Fr", "sat": "Sa"}


def valid_schedule(schedule: str) -> bool:
    s = " ".join((schedule or "").split())
    if s in SPECIAL:
        return True
    parts = s.split(" ")
    return len(parts) == 5 and all(FIELD_RE.match(p) for p in parts)


def describe(schedule: str) -> str:
    """'0 3 * * *' -> 'täglich 03:00' (häufige Muster), sonst der Ausdruck selbst."""
    s = " ".join((schedule or "").split())
    if s in SPECIAL:
        return SPECIAL[s]
    parts = s.split(" ")
    if len(parts) != 5:
        return s
    minute, hour, dom, mon, dow = parts
    if minute.startswith("*/") and hour == "*" and dom == mon == dow == "*":
        return f"alle {minute[2:]} Minuten"
    if minute.isdigit() and hour == "*" and dom == mon == dow == "*":
        return f"stündlich zur Minute {int(minute)}"
    if minute.isdigit() and hour.startswith("*/") and hour[2:].isdigit() and dom == mon == dow == "*":
        return f"alle {hour[2:]} Stunden zur Minute {int(minute)}"
    if minute.isdigit() and hour.isdigit() and mon == "*":
        t = f"{int(hour):02d}:{int(minute):02d}"
        if dom == "*" and dow == "*":
            return f"täglich {t}"
        if dom == "*" and all(d.lower() in DAYS for d in dow.split(",")):
            return ", ".join(DAYS[d.lower()] for d in dow.split(",")) + f" {t}"
        if dom == "*" and dow in ("1-5", "mon-fri"):
            return f"Mo–Fr {t}"
        if dom.isdigit() and dow == "*":
            return f"monatlich am {int(dom)}. um {t}"
    return s
