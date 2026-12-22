"""„Über syschecker“: Versionen von Server und Agents (Linux, Windows, macOS) und welche Agent-Versionen im Einsatz sind."""

from __future__ import annotations

import platform
import sqlite3
import sys

from fastapi import APIRouter, Depends, Request
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse

from . import __version__, i18n, signing, standby
from .db import Database
from .deps import api_role, get_db, require_web_user, web_role
from .web import render

router = APIRouter(include_in_schema=False)
api = APIRouter(prefix="/api/v1", tags=["reports"])

# Neu in dieser Version (kurz, für die Seite „Über“)
def _changelog_text() -> str:
    """CHANGELOG.md der Installation: Repository (git-Installation) bzw. /app im Docker-Image."""
    import sys
    from pathlib import Path
    for p in (Path(__file__).resolve().parents[2] / "CHANGELOG.md", Path.cwd() / "CHANGELOG.md",
              Path("/app/CHANGELOG.md"), Path(sys.prefix) / "share" / "syschecker" / "CHANGELOG.md"):
        try:
            return p.read_text(encoding="utf-8")
        except OSError:
            continue
    return ""


def release_notes(version: str, text: str | None = None) -> list[str]:
    """Punkte des Abschnitts „## [version]“ aus CHANGELOG.md als einfache Sätze (ohne Markdown)."""
    import re
    text = _changelog_text() if text is None else text
    items, inside = [], False
    for line in text.splitlines():
        if line.startswith("## "):
            if inside:
                break
            inside = line.startswith(f"## [{version}]")
            continue
        if not inside:
            continue
        if line.startswith("- "):
            items.append(line[2:].strip())
        elif line.startswith("  ") and items and line.strip():
            items[-1] += " " + line.strip()
    return [re.sub(r"\*(\S[^*]*)\*", r"„\1“", re.sub(r"\*\*|`", "", i)) for i in items]


CHANGES = [
    "Veraltete Programme (Browser, PDF-Reader, Java, Zoom …) als Sicherheitslücke – Windows über winget, macOS über Homebrew",
    "Inventar: Hardware, Seriennummer, Support-Ende, Inventarnummer, Garantie – mit CSV-Export und -Import",
    "Sicherheitsprotokolle der Hosts (Fehlanmeldungen, Konten, Admin-Rechte, Schadsoftware) mit Meldung und SIEM-Weiterleitung",
    "macOS-Clients: eigener Agent (ohne Zusatzsoftware), Grundschutz mit FileVault/Gatekeeper/SIP, Lücken, MDM-tauglich",
    "Windows-Firewall: Eingangsregeln je Profil ausgewertet – welcher Port ist wirklich von außen erreichbar",
    "Erkennung: mehrere Kea- und OPNsense-Instanzen (je Standort)",
    "Prometheus/Grafana: erweiterte Metriken, Beispiel-Alarme und Dashboard",
    "Server und Clients getrennt steuern: Massen-Jobs, Zeitpläne, Rollouts, Patch-Bericht je Rolle",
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
    lin, win, mac = signing.agent_release(settings), signing.windows_release(settings), signing.macos_release(settings)
    agents = []
    rows = db.query("SELECT CASE os_id WHEN 'windows' THEN 'Windows' WHEN 'macos' THEN 'macOS' ELSE 'Linux' END AS os, "
                      "agent_version, COUNT(*) AS n FROM hosts WHERE last_report IS NOT NULL GROUP BY 1, 2")
    rows.sort(key=lambda r: (r["os"] != "Linux", r["os"], r["agent_version"] or ""))
    for r in rows:
        want = {"Windows": win, "macOS": mac}.get(r["os"], lin).get("version") or ""
        agents.append({"os": r["os"], "version": r["agent_version"] or "–",
                       "hosts": r["n"], "state": _cmp(r["agent_version"] or "", want)})
    release = lambda rel: {"version": rel.get("version") or "", "sha256": rel.get("sha256") or "",  # noqa: E731
                           "signed": bool(rel.get("sig")), "error": rel.get("error") or "",
                           "mode": i18n.t({"offline": "Offline-Schlüssel", "server": "Server-Schlüssel"}.get(rel.get("mode"), ""))}
    return {
        "server": {"version": __version__, "python": platform.python_version(), "sqlite": sqlite3.sqlite_version,
                   "database": db.version(), "system": f"{platform.system()} {platform.release()}",
                   "executable": sys.executable},
        "cluster": standby.status(db),
        "linux_agent": release(lin), "windows_agent": release(win), "macos_agent": release(mac),
        "update_key": signing.key_fingerprint(lin.get("pubkey") or ""),
        "agents_in_use": agents, "changes": release_notes(__version__) or CHANGES,
    }


@router.get("/about", response_class=HTMLResponse)
def about_page(request: Request, user: str = Depends(require_web_user), db: Database = Depends(get_db)):
    return render(request, "about.html", a=about(request, db))


@api.get("/about")
def api_about(request: Request, user: str = Depends(api_role("viewer")), db: Database = Depends(get_db)):
    """Versionen: Server, Linux-, Windows- und macOS-Agent (mit Signatur-Status), Agent-Versionen im Einsatz."""
    return about(request, db)


def _sbom(request: Request) -> JSONResponse:
    from . import sbom
    doc = sbom.build(request.app.state.settings.agent_dir)
    return JSONResponse(doc, media_type="application/vnd.cyclonedx+json", headers={
        "Content-Disposition": f'attachment; filename="syschecker-{__version__}.cdx.json"'})


@api.get("/system/nodes")
def api_nodes(user: str = Depends(api_role("viewer")), db: Database = Depends(get_db)):
    """Server und Datenbank: SQLite oder PostgreSQL, alle syschecker-Server mit Rolle, Version und Lebenszeichen,
    welcher davon aktiv ist (führt Zeitpläne und Sicherungen aus) und – bei PostgreSQL – die Replikation zur
    Standby-Datenbank."""
    return standby.status(db)


@router.get("/about/license", response_class=PlainTextResponse)
def about_license(user: str = Depends(require_web_user)):
    """Lizenztext (AGPL-3.0), wie er dieser Installation beiliegt."""
    from .manuals import _read
    return PlainTextResponse(_read("LICENSE") or "https://www.gnu.org/licenses/agpl-3.0.txt")


@router.get("/about/sbom.json")
def about_sbom(request: Request, user: str = Depends(web_role("admin"))):
    """SBOM (CycloneDX) dieser Installation zum Herunterladen."""
    return _sbom(request)


@api.get("/system/sbom")
def api_sbom(request: Request, user: str = Depends(api_role("admin"))):
    """Software-Stückliste (SBOM, CycloneDX 1.5 JSON) dieser Installation: Python-Pakete der Laufzeitumgebung,
    Betriebssystem-Pakete (Debian im Docker-Image) und die ausgelieferten Agents mit SHA-256 – für Grype, Trivy,
    Dependency-Track."""
    return _sbom(request)
