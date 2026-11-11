"""Funktionsprüfung nach Updates/Neustarts (Agent-Job ``verify``).

Prüfungen je Zeile, z. B.::

    service haproxy
    port 443
    url https://localhost/health
    container web-1

Dazu automatisch (bei Rollouts): alle Dienste, die vor dem Job aktiv liefen und beim Booten starten
(``enabled``) – also genau die, die danach wieder laufen sollten.
"""

from __future__ import annotations

import re

from .db import Database

SERVICE_RE = re.compile(r"^[A-Za-z0-9@._:-]{1,200}$")
URL_RE = re.compile(r"^https?://[^\s\"'<>]{1,490}$")
CONTAINER_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$")
MAX = {"services": 100, "ports": 20, "urls": 10, "containers": 50}
DEFAULT_WAIT = 180


def parse(text: str) -> dict:
    """Textzeilen -> {"services": [...], "ports": [...], "urls": [...], "containers": [...]}"""
    out: dict[str, list] = {"services": [], "ports": [], "urls": [], "containers": []}
    for n, line in enumerate((text or "").splitlines(), 1):
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        kind, _, value = line.partition(" ")
        kind, value = kind.lower(), value.strip()
        if kind in ("service", "dienst"):
            if not SERVICE_RE.match(value):
                raise ValueError(f"Prüfung {n}: ungültiger Dienstname „{value}“")
            out["services"].append(value)
        elif kind == "port":
            if not value.isdigit() or not 0 < int(value) < 65536:
                raise ValueError(f"Prüfung {n}: Port 1–65535 angeben")
            out["ports"].append(int(value))
        elif kind == "url":
            if not URL_RE.match(value):
                raise ValueError(f"Prüfung {n}: URL mit http:// oder https:// angeben")
            out["urls"].append(value)
        elif kind == "container":
            if not CONTAINER_RE.match(value):
                raise ValueError(f"Prüfung {n}: ungültiger Containername „{value}“")
            out["containers"].append(value)
        else:
            raise ValueError(f"Prüfung {n}: „service NAME“, „port NUMMER“, „url ADRESSE“ oder „container NAME“")
    return clean(out)


def clean(params: dict) -> dict:
    """Prüft Job-Parameter (API/Rollout) und begrenzt sie."""
    services = list(dict.fromkeys(str(s) for s in params.get("services") or []))
    ports = list(dict.fromkeys(params.get("ports") or []))
    urls = list(dict.fromkeys(str(u) for u in params.get("urls") or []))
    containers = list(dict.fromkeys(str(c) for c in params.get("containers") or []))
    if any(not CONTAINER_RE.match(c) for c in containers):
        raise ValueError("Ungültiger Containername")
    if any(not SERVICE_RE.match(s) for s in services):
        raise ValueError("Ungültiger Dienstname")
    try:
        ports = [int(p) for p in ports]
    except (TypeError, ValueError):
        raise ValueError("Ports als Zahlen angeben") from None
    if any(not 0 < p < 65536 for p in ports):
        raise ValueError("Port 1–65535")
    if any(not URL_RE.match(u) for u in urls):
        raise ValueError("URL mit http:// oder https:// angeben")
    for key, limit in MAX.items():
        if len(locals()[key]) > limit:
            raise ValueError(f"Höchstens {limit} {key}")
    try:
        wait = int(params.get("wait_seconds", DEFAULT_WAIT))
    except (TypeError, ValueError):
        raise ValueError("Wartezeit in Sekunden") from None
    out = {"services": services, "ports": ports, "urls": urls, "wait_seconds": max(0, min(wait, 900))}
    if containers:
        out["containers"] = containers                    # ältere Agents ignorieren das Feld (ab Agent 0.11.13)
    return out


def format_checks(params: dict) -> str:
    return "\n".join([f"service {s}" for s in params.get("services") or []] +
                     [f"port {p}" for p in params.get("ports") or []] +
                     [f"url {u}" for u in params.get("urls") or []] +
                     [f"container {c}" for c in params.get("containers") or []])


def running_services(db: Database, host_id: str) -> list[str]:
    """Dienste, die gerade laufen und beim Booten starten – die sollen nach Update/Neustart wieder laufen."""
    return [r["name"] for r in db.query(
        "SELECT name FROM services WHERE host_id = ? AND active = 'active' AND sub = 'running' "
        "AND enabled = 'enabled' ORDER BY name", (host_id,)) if SERVICE_RE.match(r["name"])][:MAX["services"]]


def for_host(db: Database, host_id: str, checks: dict) -> dict | None:
    """Job-Parameter für einen Host aus der Rollout-Konfiguration (None = keine Prüfung)."""
    if not checks:
        return None
    services = list(checks.get("services") or [])
    if checks.get("auto_services"):
        services += running_services(db, host_id)
    params = clean({**checks, "services": services[:MAX["services"]]})
    return params if params["services"] or params["ports"] or params["urls"] or params.get("containers") else None


def from_form(form) -> dict | None:
    """Formularfelder verify_auto (Haken), checks (Zeilen), verify_wait (s) -> Rollout-Konfiguration oder None."""
    explicit = parse(str(form.get("checks") or ""))
    auto = bool(form.get("verify_auto"))
    try:
        wait = int(form.get("verify_wait") or DEFAULT_WAIT)
    except (TypeError, ValueError):
        raise ValueError("Wartezeit der Prüfung in Sekunden angeben") from None
    if not auto and not (explicit["services"] or explicit["ports"] or explicit["urls"] or explicit.get("containers")):
        return None
    return {**explicit, "auto_services": auto, "wait_seconds": max(0, min(wait, 900))}
