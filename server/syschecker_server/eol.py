"""Support-Ende (End of Life) der Betriebssysteme.

Quelle: eingebaute Tabelle (Stand der Version) plus – wenn eingeschaltet – täglicher Abgleich mit
https://endoflife.date (öffentliche API, nur Download). Eigene Einträge unter Verwaltung → Grenzwerte haben Vorrang.

Gemeint ist das Ende der **kostenlosen Sicherheitsupdates**: Ubuntu = Standard-Support (ohne Ubuntu Pro/ESM),
Debian = Debian-LTS, RHEL/Rocky/Alma = Ende der Wartung. Windows: Ende der Sicherheitsupdates je Version laut
Microsoft-Lebenszyklus (Windows 10/11 Home/Pro bzw. Enterprise/Education, Windows Server erweiterter Support, ohne
kostenpflichtige ESU); nur eingebaut, kein Abgleich. macOS: Apple nennt kein Datum; üblich sind Sicherheitsupdates für
die drei neuesten Hauptversionen – eingebaut nur bereits abgelaufene Versionen, der Rest kommt von endoflife.date.
"""

from __future__ import annotations

import json
import logging
import re
import time
import urllib.request
from datetime import date

from . import tlsctx
from .db import Database

log = logging.getLogger("syschecker.eol")

API = "https://endoflife.date/api/{product}.json"
# os_id -> (endoflife.date-Produkt, Zyklus aus VERSION_ID: "full" oder "major")
PRODUCTS = {"ubuntu": ("ubuntu", "full"), "debian": ("debian", "major"), "rocky": ("rocky-linux", "major"),
            "almalinux": ("almalinux", "major"), "rhel": ("rhel", "major"), "centos": ("centos", "major"),
            "fedora": ("fedora", "major"), "opensuse-leap": ("opensuse", "full"), "sles": ("sles", "full"),
            "ol": ("oracle-linux", "major"), "macos": ("macos", "major")}
# eingebaut (ohne Gewähr, Stand 10/2026) – wird vom Abgleich überschrieben
BUILTIN = {
    "ubuntu 18.04": "2023-05-31", "ubuntu 20.04": "2025-05-29", "ubuntu 22.04": "2027-06-01",
    "ubuntu 24.04": "2029-05-31", "ubuntu 24.10": "2025-07-10", "ubuntu 25.04": "2026-01-15",
    "ubuntu 25.10": "2026-07-09", "ubuntu 26.04": "2031-05-31",
    "debian 10": "2024-06-30", "debian 11": "2026-08-31", "debian 12": "2028-06-30", "debian 13": "2030-06-30",
    "rhel 7": "2024-06-30", "rhel 8": "2029-05-31", "rhel 9": "2032-05-31", "rhel 10": "2035-05-31",
    "rocky 8": "2029-05-31", "rocky 9": "2032-05-31", "rocky 10": "2035-05-31",
    "almalinux 8": "2029-05-31", "almalinux 9": "2032-05-31", "almalinux 10": "2035-05-31",
    "centos 7": "2024-06-30", "fedora 40": "2025-05-13", "fedora 41": "2025-12-15", "fedora 42": "2026-05-13",
    "fedora 43": "2026-12-09", "opensuse-leap 15.5": "2024-12-31", "opensuse-leap 15.6": "2026-04-30",
    "opensuse-leap 16.0": "2027-10-31", "sles 12": "2024-10-31", "sles 15": "2031-07-31",
    # Windows (Schlüssel siehe windows_key): Home/Pro, „-e“ = Enterprise/Education
    "windows-10 22h2": "2025-10-14", "windows-10-e 22h2": "2025-10-14",
    "windows-11 22h2": "2024-10-08", "windows-11 23h2": "2025-11-11", "windows-11 24h2": "2026-10-13",
    "windows-11 25h2": "2027-10-12", "windows-11-e 22h2": "2025-10-14", "windows-11-e 23h2": "2026-11-10",
    "windows-11-e 24h2": "2027-10-12", "windows-11-e 25h2": "2028-10-10",
    "windows-server 2016": "2027-01-12", "windows-server 2019": "2029-01-09", "windows-server 2022": "2031-10-14",
    "windows-server 2025": "2034-10-10",
    # macOS (Hauptversion): Ende der Sicherheitsupdates, sobald Apple keine mehr liefert
    "macos 11": "2023-09-26", "macos 12": "2024-09-16", "macos 13": "2025-09-15",
}
_WIN_SERVER_RE = re.compile(r"Server (\d{4})")
_WIN_RELEASE_RE = re.compile(r"\((\d{2}H\d)\b", re.I)


def windows_key(pretty: str) -> str:
    """„Microsoft Windows 11 Pro (24H2, Build 26100.4061)“ -> „windows-11 24h2“, Server -> „windows-server 2022“."""
    pretty = pretty or ""
    m = _WIN_SERVER_RE.search(pretty)
    if m:
        return f"windows-server {m.group(1)}"
    rel = _WIN_RELEASE_RE.search(pretty)
    major = "11" if "Windows 11" in pretty else "10" if "Windows 10" in pretty else ""
    if not rel or not major:
        return "windows"
    edition = "-e" if re.search(r"Enterprise|Education", pretty) else ""
    return f"windows-{major}{edition} {rel.group(1).lower()}"


def key_for(os_id: str, version: str, pretty: str = "") -> str:
    if (os_id or "").lower() == "windows":
        return windows_key(pretty)
    os_id, version = (os_id or "").lower(), (version or "").strip()
    _, mode = PRODUCTS.get(os_id, ("", "full"))
    if mode == "major":
        version = version.split(".")[0]
    return f"{os_id} {version}".strip()


def _table(db: Database) -> dict:
    data = dict(BUILTIN)
    try:
        data.update({k: v for k, v in json.loads(db.get_setting("eol_synced") or "{}").items() if v})
        data.update({k: v for k, v in json.loads(db.get_setting("eol_overrides") or "{}").items() if v})
    except ValueError:
        pass
    return data


def eol_for(db: Database, os_id: str, version: str, pretty: str = "") -> tuple[str, str] | None:
    """(Datum JJJJ-MM-TT, Quelle) oder None (unbekannt bzw. rollendes Release wie Arch).
    Windows braucht den Anzeigenamen (pretty), Version allein unterscheidet Server 2025 und Windows 11 24H2 nicht."""
    key = key_for(os_id, version, pretty)
    overrides = json.loads(db.get_setting("eol_overrides") or "{}")
    if overrides.get(key):
        return overrides[key], "eigener Eintrag"
    synced = json.loads(db.get_setting("eol_synced") or "{}")
    if synced.get(key):
        return synced[key], "endoflife.date"
    if BUILTIN.get(key):
        return BUILTIN[key], "eingebaut"
    if os_id == "sles" and BUILTIN.get(f"sles {version.split('.')[0]}"):
        return BUILTIN[f"sles {version.split('.')[0]}"], "eingebaut"
    return None


def days_left(eol: str, today: date | None = None) -> int:
    return (date.fromisoformat(eol) - (today or date.today())).days


def _pick(product: str, cycle: dict) -> str | None:
    """Datum des Endes der kostenlosen Sicherheitsupdates aus einem endoflife.date-Eintrag."""
    candidates = [cycle.get("eol")]
    if product == "debian":                      # Debian-LTS ist frei verfügbar
        candidates.insert(0, cycle.get("extendedSupport"))
    for c in candidates:
        if isinstance(c, str) and len(c) == 10:
            return c
    return None


def sync(db: Database, fetch=None) -> int:
    """Daten von endoflife.date holen; liefert die Zahl der Einträge."""
    fetch = fetch or _http_get
    wanted = {r["os_id"] for r in db.query("SELECT DISTINCT os_id FROM hosts WHERE os_id IS NOT NULL")} | \
        {"ubuntu", "debian", "rocky", "almalinux"}
    out = {}
    errors = []
    for os_id in sorted(wanted):
        if os_id not in PRODUCTS:
            continue
        product, mode = PRODUCTS[os_id]
        try:
            for cycle in json.loads(fetch(API.format(product=product))):
                d = _pick(product, cycle)
                if d and cycle.get("cycle"):
                    out[f"{os_id} {cycle['cycle']}"] = d
        except (OSError, ValueError) as e:
            errors.append(f"{product}: {e}")
    if out:
        db.set_setting("eol_synced", json.dumps(out))
    db.set_setting("eol_last_sync", str(int(time.time())))
    db.set_setting("eol_sync_error", "; ".join(errors)[:500])
    return len(out)


def _http_get(url: str) -> bytes:
    req = urllib.request.Request(url, headers={"User-Agent": "syschecker", "Accept": "application/json"})
    with urllib.request.urlopen(req, timeout=30, context=tlsctx.context()) as resp:
        return resp.read()


def scheduled_task(db: Database):
    def sync_if_due(now_ts: float) -> None:
        if (db.get_setting("eol_sync") or "1") != "1":
            return
        if int(db.get_setting("eol_last_sync") or 0) > now_ts - 86400:
            return
        try:
            log.info("EOL-Abgleich: %s Einträge", sync(db))
        except Exception as e:  # noqa: BLE001
            db.set_setting("eol_last_sync", str(int(now_ts)))
            log.warning("EOL-Abgleich fehlgeschlagen: %s", e)
    return sync_if_due
