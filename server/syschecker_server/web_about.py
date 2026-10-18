"""„Über syschecker“: Versionen von Server und Agents und welche Agent-Versionen im Einsatz sind."""

from __future__ import annotations

import platform
import sqlite3
import sys

from fastapi import APIRouter, Depends, Request
from fastapi.responses import HTMLResponse

from . import __version__, signing
from .db import Database
from .deps import api_role, get_db, require_web_user
from .web import render

router = APIRouter(include_in_schema=False)
api = APIRouter(prefix="/api/v1", tags=["reports"])

# Neu in dieser Version (kurz, für die Seite „Über“)
CHANGES = [
    "Server und Clients: Rolle je Host, eigene Regeln für Clients (nicht verbunden statt offline, verwaist nach 30 Tagen)",
    "Clients aufnehmen: GPO-Startskript mit automatischer Freigabe (AD + Client-Netz), SSH-Push für Linux",
    "Gefundene Geräte aus AD und DHCP (Kea, Windows-DHCP, OPNsense)",
    "Proxmox selbst überwachen: Nodes, Storages mit Prognose, ZFS, Ceph, Quorum, Zertifikate",
    "Windows auf Linux-Niveau: Grundschutz, Lücken aus fehlenden Sicherheitsupdates, Support-Ende, Diagnose",
    "Wiederherstellungstest für VM-Backups",
    "Benachrichtigungen auch über Microsoft Teams, Matrix, Telegram, ntfy und Webhook",
    "Hell/Dunkel-Modus, Daten-Export, Windows-Updates nach Plan",
]


def _cmp(have: str, want: str) -> str:
    if not have or not want:
        return "unbekannt"
    a, b = signing.version_tuple(have), signing.version_tuple(want)
    return "aktuell" if a == b else "veraltet" if a < b else "neuer"


def about(request: Request, db: Database) -> dict:
    settings = request.app.state.settings
    lin, win = signing.agent_release(settings), signing.windows_release(settings)
    agents = []
    for r in db.query("SELECT os_id = 'windows' AS win, agent_version, COUNT(*) AS n FROM hosts "
                      "WHERE last_report IS NOT NULL GROUP BY 1, 2 ORDER BY 1, 2"):
        want = (win if r["win"] else lin).get("version") or ""
        agents.append({"os": "Windows" if r["win"] else "Linux", "version": r["agent_version"] or "–",
                       "hosts": r["n"], "state": _cmp(r["agent_version"] or "", want)})
    release = lambda rel: {"version": rel.get("version") or "", "sha256": rel.get("sha256") or "",  # noqa: E731
                           "signed": bool(rel.get("sig")), "error": rel.get("error") or "",
                           "mode": {"offline": "Offline-Schlüssel", "server": "Server-Schlüssel"}.get(rel.get("mode"), "")}
    return {
        "server": {"version": __version__, "python": platform.python_version(), "sqlite": sqlite3.sqlite_version,
                   "system": f"{platform.system()} {platform.release()}", "executable": sys.executable},
        "linux_agent": release(lin), "windows_agent": release(win),
        "update_key": signing.key_fingerprint(lin.get("pubkey") or ""),
        "agents_in_use": agents, "changes": CHANGES,
    }


@router.get("/about", response_class=HTMLResponse)
def about_page(request: Request, user: str = Depends(require_web_user), db: Database = Depends(get_db)):
    return render(request, "about.html", a=about(request, db))


@api.get("/about")
def api_about(request: Request, user: str = Depends(api_role("viewer")), db: Database = Depends(get_db)):
    """Versionen: Server, Linux- und Windows-Agent (mit Signatur-Status), Agent-Versionen im Einsatz."""
    return about(request, db)
