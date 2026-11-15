"""Konfiguration über Umgebungsvariablen."""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
ROLES = ("all", "web", "ingest", "worker")


@dataclass
class Settings:
    db_path: str = field(default_factory=lambda: os.environ.get("SYSCHECKER_DB", "data/syschecker.db"))
    # PostgreSQL statt SQLite (postgresql://benutzer:passwort@host:5432/syschecker); leer = SQLite-Datei db_path.
    # db_path bleibt das Datenverzeichnis (Schlüssel, Backups).
    database_url: str = field(default_factory=lambda: os.environ.get("SYSCHECKER_DATABASE_URL", "").strip())
    # Öffentliche URL, unter der Agents und Installer den Server erreichen.
    public_url: str = field(default_factory=lambda: os.environ.get("SYSCHECKER_PUBLIC_URL", "").rstrip("/"))
    admin_user: str = field(default_factory=lambda: os.environ.get("SYSCHECKER_ADMIN_USER", "admin"))
    admin_password: str = field(default_factory=lambda: os.environ.get("SYSCHECKER_ADMIN_PASSWORD", ""))
    enroll_token: str = field(default_factory=lambda: os.environ.get("SYSCHECKER_ENROLL_TOKEN", ""))
    api_token: str = field(default_factory=lambda: os.environ.get("SYSCHECKER_API_TOKEN", ""))
    agent_dir: str = field(default_factory=lambda: os.environ.get("SYSCHECKER_AGENT_DIR", str(REPO_ROOT / "agent")))
    boot_dir: str = field(default_factory=lambda: os.environ.get("SYSCHECKER_BOOT_DIR", "data/boot"))
    # Nach wie vielen Sekunden ohne Meldung gilt ein Host als offline.
    offline_after: int = field(default_factory=lambda: int(os.environ.get("SYSCHECKER_OFFLINE_AFTER", "30")))
    # Vollständiges Inventar (Sekunden)
    report_interval: int = field(default_factory=lambda: int(os.environ.get("SYSCHECKER_REPORT_INTERVAL", "300")))
    # Lebenszeichen der Agents (Job-Abfrage) und ICMP-Ping vom Server (Sekunden)
    heartbeat_interval: int = field(default_factory=lambda: int(os.environ.get("SYSCHECKER_HEARTBEAT_INTERVAL", "10")))
    ping_interval: int = field(default_factory=lambda: int(os.environ.get("SYSCHECKER_PING_INTERVAL", "10")))
    # Hintergrund-Thread für Benachrichtigungen und Offline-Erkennung (in Tests aus)
    background_tasks: bool = True
    # Rolle des Prozesses (getrennte Container, siehe docs/architektur.md):
    #   all    – alles in einem Prozess (Standard, systemd/ein Container)
    #   web    – Oberfläche und REST-API für Benutzer, ohne Hintergrundaufgaben
    #   ingest – nur was Agents und Installer brauchen (Melden, Jobs, Installer, Boot-Dateien)
    #   worker – nur Hintergrundaufgaben (Zeitpläne, Ping, Benachrichtigungen, Weiterleitung); genau einmal starten
    role: str = field(default_factory=lambda: os.environ.get("SYSCHECKER_ROLE", "all").strip().lower() or "all")
    # HTTPS erzwingen: Web, API und Agent nur über HTTPS (Standard). Für lokale Tests abschaltbar.
    require_https: bool = field(
        default_factory=lambda: os.environ.get("SYSCHECKER_REQUIRE_HTTPS", "true").lower() in ("1", "true", "yes"))
    # Optionale HTTP-Adresse NUR für Boot-Dateien und Installer-Konfiguration (PXE/iPXE können oft kein HTTPS).
    # Agent-Code und Agent-Verbindungen laufen trotzdem über SYSCHECKER_PUBLIC_URL (HTTPS).
    provisioning_url: str = field(default_factory=lambda: os.environ.get("SYSCHECKER_PROVISIONING_URL", "").rstrip("/"))
    # Eigenes Zertifikat direkt im Server (ohne Reverse-Proxy)
    tls_cert: str = field(default_factory=lambda: os.environ.get("SYSCHECKER_TLS_CERT", ""))
    tls_key: str = field(default_factory=lambda: os.environ.get("SYSCHECKER_TLS_KEY", ""))
    # CA-Zertifikat (PEM), das neuen Maschinen mitgegeben wird (interne CA)
    ca_file: str = field(default_factory=lambda: os.environ.get("SYSCHECKER_CA_FILE", ""))
    # Cookies nur über HTTPS senden (Standard: wie require_https)
    secure_cookies: bool = field(default_factory=lambda: os.environ.get(
        "SYSCHECKER_SECURE_COOKIES", os.environ.get("SYSCHECKER_REQUIRE_HTTPS", "true")).lower() in ("1", "true", "yes"))

    # Agent-Updates: Signaturschlüssel des Servers (Standard: neben der Datenbank) oder – sicherer – nur der
    # öffentliche Schlüssel eines offline verwahrten Schlüssels (dann signiert der Admin, nicht der Server)
    agent_signing_key: str = field(default_factory=lambda: os.environ.get("SYSCHECKER_AGENT_SIGNING_KEY", ""))
    agent_pubkey: str = field(default_factory=lambda: os.environ.get("SYSCHECKER_AGENT_PUBKEY", "").strip())
    # Kontosperre: nach so vielen Fehlversuchen (Passwort oder 2FA-Code) für so viele Minuten (0 = aus)
    lock_after: int = field(default_factory=lambda: int(os.environ.get("SYSCHECKER_LOCK_AFTER", "5")))
    lock_minutes: int = field(default_factory=lambda: int(os.environ.get("SYSCHECKER_LOCK_MINUTES", "15")))
    # Sperre pro Absender-Adresse (zusätzlich zur Kontosperre; 0 = aus)
    ip_lock_after: int = field(default_factory=lambda: int(os.environ.get("SYSCHECKER_IP_LOCK_AFTER", "10")))
    ip_lock_minutes: int = field(default_factory=lambda: int(os.environ.get("SYSCHECKER_IP_LOCK_MINUTES", "30")))
    # Quelle der Sicherheitsmeldungen (OSV-Bucket oder interner Spiegel, auch file:///…)
    osv_url: str = field(default_factory=lambda: os.environ.get("SYSCHECKER_OSV_URL", "").rstrip("/"))
    # Backups (Standard: Unterordner neben der Datenbank)
    backup_dir: str = field(default_factory=lambda: os.environ.get("SYSCHECKER_BACKUP_DIR", ""))

    def __post_init__(self) -> None:
        if self.role not in ROLES:
            raise ValueError(f"SYSCHECKER_ROLE={self.role!r} unbekannt – erlaubt: {', '.join(ROLES)}")
        data = Path(self.db_path).resolve().parent
        if not self.agent_signing_key:
            self.agent_signing_key = str(data / "agent-signing.key")
        if not self.backup_dir:
            self.backup_dir = str(data / "backups")

    @property
    def database(self) -> str:
        """Ziel für ``Database``: PostgreSQL-Adresse oder Pfad der SQLite-Datei."""
        return self.database_url or self.db_path

    def ca_pem(self) -> str:
        if not self.ca_file:
            return ""
        try:
            pem = Path(self.ca_file).read_text()
        except OSError:
            return ""
        return pem if "BEGIN CERTIFICATE" in pem else ""
