"""Konfiguration über Umgebungsvariablen."""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]


@dataclass
class Settings:
    db_path: str = field(default_factory=lambda: os.environ.get("SYSCHECKER_DB", "data/syschecker.db"))
    # Öffentliche URL, unter der Agents und Installer den Server erreichen.
    public_url: str = field(default_factory=lambda: os.environ.get("SYSCHECKER_PUBLIC_URL", "").rstrip("/"))
    admin_user: str = field(default_factory=lambda: os.environ.get("SYSCHECKER_ADMIN_USER", "admin"))
    admin_password: str = field(default_factory=lambda: os.environ.get("SYSCHECKER_ADMIN_PASSWORD", ""))
    enroll_token: str = field(default_factory=lambda: os.environ.get("SYSCHECKER_ENROLL_TOKEN", ""))
    api_token: str = field(default_factory=lambda: os.environ.get("SYSCHECKER_API_TOKEN", ""))
    agent_dir: str = field(default_factory=lambda: os.environ.get("SYSCHECKER_AGENT_DIR", str(REPO_ROOT / "agent")))
    boot_dir: str = field(default_factory=lambda: os.environ.get("SYSCHECKER_BOOT_DIR", "data/boot"))
    # Nach wie vielen Sekunden ohne Meldung gilt ein Host als offline.
    offline_after: int = field(default_factory=lambda: int(os.environ.get("SYSCHECKER_OFFLINE_AFTER", "1800")))
    report_interval: int = field(default_factory=lambda: int(os.environ.get("SYSCHECKER_REPORT_INTERVAL", "900")))
    # Hintergrund-Thread für Benachrichtigungen und Offline-Erkennung (in Tests aus)
    background_tasks: bool = True
    # Cookies nur über HTTPS senden (hinter TLS-Proxy auf true setzen).
    secure_cookies: bool = field(
        default_factory=lambda: os.environ.get("SYSCHECKER_SECURE_COOKIES", "false").lower() in ("1", "true", "yes"))
