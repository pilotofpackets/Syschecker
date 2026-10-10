"""TLS für ausgehende Verbindungen des Servers (E-Mail, Slack, OSV-Abgleich, Proxmox im Modus „gegen CA prüfen“).

Vertraut werden die CAs des Betriebssystems **und** die interne CA aus ``SYSCHECKER_CA_FILE`` – dieselbe, die
syschecker auch an neue Maschinen verteilt. So klappt z. B. ein interner Mailserver mit Zertifikat der eigenen CA
auch im Docker-Container, in dessen Zertifikatsspeicher die CA nicht steckt.
"""

from __future__ import annotations

import logging
import os
import ssl
from pathlib import Path

log = logging.getLogger("syschecker.tls")

_ca_file = os.environ.get("SYSCHECKER_CA_FILE", "")


def configure(ca_file: str) -> None:
    global _ca_file
    _ca_file = ca_file or ""


def internal_ca() -> str:
    if not _ca_file:
        return ""
    try:
        pem = Path(_ca_file).read_text()
    except OSError as e:
        log.warning("Interne CA %s nicht lesbar: %s", _ca_file, e)
        return ""
    return pem if "BEGIN CERTIFICATE" in pem else ""


def context(extra_pem: str = "") -> ssl.SSLContext:
    """System-CAs + interne CA (+ optional weitere PEM-Zertifikate), Hostname wird geprüft."""
    ctx = ssl.create_default_context()
    added = False
    for pem in (internal_ca(), extra_pem):
        if pem and pem.strip():
            try:
                ctx.load_verify_locations(cadata=pem)
                added = True
            except (ssl.SSLError, ValueError) as e:
                log.warning("CA-Zertifikat nicht ladbar: %s", e)
    if added and hasattr(ssl, "VERIFY_X509_STRICT"):
        # Python ≥ 3.13 prüft streng nach RFC 5280; viele interne CAs (z. B. ältere Windows-/OpenSSL-CAs) erfüllen
        # das nicht vollständig. Die Signaturprüfung selbst bleibt unverändert.
        ctx.verify_flags &= ~ssl.VERIFY_X509_STRICT
    return ctx
