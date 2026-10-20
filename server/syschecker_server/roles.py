"""Prozess-Rollen für getrennte Container (SYSCHECKER_ROLE, siehe docs/architektur.md).

Alle Rollen laufen aus demselben Image und teilen sich die Datenbank. Die Rolle entscheidet nur, welche
Pfade ein Prozess beantwortet und ob er die Hintergrundaufgaben startet:

- all    – alles (Standard für einen Container oder systemd)
- web    – Oberfläche und Benutzer-API (später auch die Handy-App), keine Hintergrundaufgaben
- ingest – nur Agent- und Installer-Pfade; darf ins Netz der Maschinen bzw. per VPN erreichbar sein,
           ohne dass Anmeldeseite oder Admin-API dort sichtbar sind
- worker – nur Hintergrundaufgaben (Zeitpläne, Ping, Benachrichtigungen, Weiterleitung); antwortet nur auf
           /healthz und darf genau einmal laufen
"""

from __future__ import annotations

# Was Agents, Installer und neu installierte Maschinen brauchen – sonst nichts.
INGEST_PREFIXES = (
    "/api/v1/agent/",            # Registrieren, Melden, Jobs (Agent-Token)
    "/agent/",                   # Linux-Agent und Signatur
    "/macos/",                   # macOS-Installer, Agent, Signatur, Version
    "/boot/",                    # PXE/iPXE-Boot-Dateien
    "/provision/",               # Installer-Konfiguration je Bereitstellungs-Token
)
INGEST_PATHS = frozenset({
    "/healthz",
    "/ca.crt",
    "/install.sh",
    "/api/v1/windows/setup",     # Windows-Einrichtung (Bauplan-Token)
    "/api/v1/windows/setup/log",
    "/windows/install-agent.ps1",
    "/windows/syschecker-agent.ps1",
    "/windows/syschecker-agent.ps1.sig",
    "/windows/agent-version",
})
WORKER_PATHS = frozenset({"/healthz"})


def background(role: str) -> bool:
    """Startet dieser Prozess die Hintergrundaufgaben?"""
    return role in ("all", "worker")


def allowed(role: str, path: str) -> bool:
    """Beantwortet ein Prozess dieser Rolle den Pfad? (web und all: alles)"""
    if role == "ingest":
        return path in INGEST_PATHS or path.startswith(INGEST_PREFIXES)
    if role == "worker":
        return path in WORKER_PATHS
    return True
