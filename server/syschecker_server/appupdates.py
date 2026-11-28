"""Veraltete Programme auf Windows- und macOS-Rechnern (Browser, PDF-Reader, Java, Zoom …).

Quellen:
- **Windows:** der Agent fragt winget (``winget upgrade``), welche installierten Programme eine neuere Version im
  winget-Katalog haben – Hersteller-Daten, kein Raten. Abstand einstellbar (Standard 2 Stunden, ``winget_hours``), der
  Server gibt ihn dem Agent mit der Antwort auf den Bericht. Aktualisieren per Job ``app_update`` (winget).
- **macOS:** der Server vergleicht die installierten Programme mit dem öffentlichen Homebrew-Katalog
  (https://formulae.brew.sh/api/cask.json, nur Download; neu geladen alle ``cask_hours``, Standard 2 Stunden,
  verglichen wird bei jedem Bericht eines Macs). Aktualisieren macht der Benutzer selbst
  (Mitteilung per Knopf „Benutzer erinnern“) – ohne MDM installiert syschecker auf Macs nichts.

Jedes veraltete Programm wird aufgelistet; als **Sicherheitslücke** zählen standardmäßig nur riskante Programme
(Muster-Liste, in den Einstellungen änderbar) – oder alle.
"""

from __future__ import annotations

import hashlib
import json
import logging
import re
import time
import urllib.request

from . import tlsctx
from .db import Database, now

log = logging.getLogger("syschecker.appupdates")
BUCKET = "Veraltetes Programm"
CASK_API = "https://formulae.brew.sh/api/cask.json"
RISKY_DEFAULT = """# eine Zeile je Muster: ganzes Wort bzw. Wortfolge im Programmnamen, Groß-/Kleinschreibung egal
chrome
firefox
microsoft edge
brave
opera
vivaldi
thunderbird
acrobat
adobe reader
foxit
java
jre
jdk
openjdk
zoom
microsoft teams
teams
webex
slack
skype
anydesk
teamviewer
7-zip
winrar
vlc
keepass
keepassxc
putty
winscp
filezilla
notepad++
libreoffice
citrix workspace
openvpn
wireguard
forticlient
anyconnect
secure client
globalprotect
wireshark
"""
DEFAULTS = {"enabled": True, "cask_sync": True, "scope": "risky", "risky_patterns": RISKY_DEFAULT, "winget_hours": 2,
            "cask_hours": 2}
HOURS = (1, 24)
SCOPES = {"risky": "nur riskante Programme (Liste)", "all": "alle veralteten Programme"}
WINGET_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._+-]{0,127}$")


# --------------------------------------------------------------------------
# Einstellungen
# --------------------------------------------------------------------------

def config(db: Database) -> dict:
    cfg = dict(DEFAULTS)
    try:
        cfg.update(json.loads(db.get_setting("appupdates_config") or "{}"))
    except ValueError:
        pass
    return cfg


def save_config(db: Database, data: dict, user: str) -> dict:
    cfg = config(db)
    for key in ("enabled", "cask_sync"):
        if key in data:
            cfg[key] = bool(data[key]) and str(data[key]).lower() not in ("0", "false", "no")
    for key in ("winget_hours", "cask_hours"):
        if key in data:
            try:
                hours = int(data[key])
            except (TypeError, ValueError):
                raise ValueError(f"{key}: ganze Stunden") from None
            if not HOURS[0] <= hours <= HOURS[1]:
                raise ValueError(f"{key}: {HOURS[0]} bis {HOURS[1]} Stunden")
            cfg[key] = hours
    if "scope" in data:
        if data["scope"] not in SCOPES:
            raise ValueError("scope: risky oder all")
        cfg["scope"] = data["scope"]
    if "risky_patterns" in data:
        text = str(data["risky_patterns"] or "")
        if len(text) > 20000:
            raise ValueError("Muster-Liste zu lang")
        cfg["risky_patterns"] = text
    db.set_setting("appupdates_config", json.dumps(cfg))
    db.audit(user, "settings.appupdates", f"{'an' if cfg['enabled'] else 'aus'}, Lücke: {cfg['scope']}, "
                                          f"winget alle {cfg['winget_hours']} h, Homebrew alle {cfg['cask_hours']} h")
    for h in db.query("SELECT id FROM hosts WHERE os_id IN ('windows', 'macos')"):
        mark(db, h["id"], cfg)
    return cfg


def patterns(cfg: dict) -> list[str]:
    return [p.strip().lower() for p in str(cfg.get("risky_patterns") or "").splitlines()
            if p.strip() and not p.strip().startswith("#")]


def is_risky(name: str, cfg: dict) -> bool:
    """Muster als ganzes Wort: „opera“ trifft „Opera Stable“, aber nicht „Operations Manager“."""
    n = (name or "").lower()
    return any(re.search(r"(?<![a-z0-9])" + re.escape(p) + r"(?![a-z0-9])", n) for p in patterns(cfg))


# --------------------------------------------------------------------------
# Versionen
# --------------------------------------------------------------------------

def _nums(v: str) -> list[int]:
    return [int(x) for x in re.findall(r"\d+", str(v or ""))][:6]


def is_older(installed: str, latest: str) -> bool:
    """Nur über die gemeinsame Länge vergleichen (6.2.5 vs. 6.2.5.41234 = gleich) – lieber eine Meldung zu wenig."""
    a, b = _nums(installed), _nums(latest)
    n = min(len(a), len(b))
    return n > 0 and a[:n] < b[:n]


# --------------------------------------------------------------------------
# Homebrew-Katalog (macOS)
# --------------------------------------------------------------------------

def parse_casks(data: list) -> dict:
    """{app-name (klein, ohne .app): {token, version, name}} aus cask.json."""
    out: dict = {}
    for c in data if isinstance(data, list) else []:
        version = str(c.get("version") or "").split(",")[0].strip()
        if not version or version == "latest" or c.get("deprecated") or c.get("disabled"):
            continue
        apps = []
        for art in c.get("artifacts") or []:
            if isinstance(art, dict) and isinstance(art.get("app"), list):
                apps += [a for a in art["app"] if isinstance(a, str)]
        for a in apps:
            key = a.rsplit("/", 1)[-1].removesuffix(".app").strip().lower()
            if key and key not in out:
                out[key] = {"token": c.get("token") or "", "version": version,
                            "name": (c.get("name") or [key])[0], "homepage": c.get("homepage") or ""}
    return out


def sync_casks(db: Database, fetch=None) -> int:
    fetch = fetch or _http_get
    try:
        catalog = parse_casks(json.loads(fetch(CASK_API)))
    except (OSError, ValueError) as e:
        db.set_setting("appupdates_cask_error", str(e)[:300])
        db.set_setting("appupdates_cask_sync", str(int(time.time())))
        raise
    with db.tx() as c:
        c.execute("DELETE FROM cask_catalog")
        c.executemany("INSERT INTO cask_catalog(app, token, version, name, homepage) VALUES(?, ?, ?, ?, ?)",
                      [(k, v["token"], v["version"], v["name"], v["homepage"]) for k, v in catalog.items()])
    db.set_setting("appupdates_cask_sync", str(int(time.time())))
    db.set_setting("appupdates_cask_error", "")
    for h in db.query("SELECT id FROM hosts WHERE os_id = 'macos'"):
        compute_macos(db, h["id"])
    return len(catalog)


def _http_get(url: str) -> bytes:
    req = urllib.request.Request(url, headers={"User-Agent": "syschecker", "Accept": "application/json"})
    with urllib.request.urlopen(req, timeout=60, context=tlsctx.context()) as resp:
        return resp.read()


def scheduled_task(db: Database):
    def tick(now_ts: float) -> None:
        cfg = config(db)
        if not (cfg["enabled"] and cfg["cask_sync"]):
            return
        if not db.one("SELECT 1 AS x FROM hosts WHERE os_id = 'macos' LIMIT 1"):
            return
        if int(db.get_setting("appupdates_cask_sync") or 0) > now_ts - cfg["cask_hours"] * 3600:
            return
        try:
            log.info("Homebrew-Katalog: %s Programme", sync_casks(db))
        except Exception as e:  # noqa: BLE001
            log.warning("Homebrew-Katalog nicht abrufbar: %s", e)
    return tick


# --------------------------------------------------------------------------
# Je Host
# --------------------------------------------------------------------------

def _store(db: Database, host_id: str, rows: list[dict]) -> None:
    cfg = config(db)
    old = {r["name"]: r["first_seen"] for r in db.query("SELECT name, first_seen FROM app_updates WHERE host_id = ?",
                                                        (host_id,))}
    with db.tx() as c:
        c.execute("DELETE FROM app_updates WHERE host_id = ?", (host_id,))
        c.executemany("INSERT OR REPLACE INTO app_updates(host_id, name, app_id, installed, available, source, risky, "
                      "first_seen) VALUES(?, ?, ?, ?, ?, ?, ?, ?)",
                      [(host_id, r["name"][:200], r.get("app_id", "")[:200], r["installed"][:60], r["available"][:60],
                        r["source"], 1 if is_risky(r["name"], cfg) else 0, old.get(r["name"][:200], now()))
                       for r in rows][:2000])
        c.execute("UPDATE hosts SET outdated_apps = ? WHERE id = ?", (len(rows), host_id))


def ingest_windows(db: Database, host_id: str, raw) -> int:
    """Liste vom Windows-Agent (winget upgrade): [{name, id, installed, available, source}]."""
    if not config(db)["enabled"] or not isinstance(raw, list):
        return 0
    rows = []
    for r in raw[:2000]:
        if not isinstance(r, dict) or not r.get("name") or not r.get("available"):
            continue
        app_id = str(r.get("id") or "")
        rows.append({"name": str(r["name"]).strip(), "app_id": app_id if WINGET_ID_RE.match(app_id) else "",
                     "installed": str(r.get("installed") or ""), "available": str(r["available"]),
                     "source": "winget"})
    _store(db, host_id, rows)
    return len(rows)


def compute_macos(db: Database, host_id: str) -> int:
    """Programme eines Macs mit dem Homebrew-Katalog vergleichen. Abgeglichen wird über den Namen – Apples eigene
    Programme (Herkunft „apple“ oder unter /System/) bleiben deshalb draußen: die kommen über softwareupdate, und
    ein gleichnamiges Fremdprogramm im Katalog („Batteries“) wäre sonst ein falsches „veraltet“. Selbst gebaute
    Apps auch nicht."""
    if not config(db)["enabled"]:
        return 0
    rows = []
    for p in db.query("SELECT p.name, p.version, c.version AS latest, c.token FROM packages p JOIN cask_catalog c "
                      "ON c.app = lower(p.name) WHERE p.host_id = ? "
                      "AND COALESCE(p.source, '') NOT IN ('development', 'apple') "
                      "AND COALESCE(p.path, '') NOT LIKE '/System/%'", (host_id,)):
        if is_older(p["version"], p["latest"]):
            rows.append({"name": p["name"], "app_id": p["token"], "installed": p["version"],
                         "available": p["latest"], "source": "homebrew"})
    _store(db, host_id, rows)
    return len(rows)


def mark(db: Database, host_id: str, cfg: dict | None = None) -> None:
    cfg = cfg or config(db)
    for r in db.query("SELECT name FROM app_updates WHERE host_id = ?", (host_id,)):
        db.execute("UPDATE app_updates SET risky = ? WHERE host_id = ? AND name = ?",
                   (1 if is_risky(r["name"], cfg) else 0, host_id, r["name"]))


def vuln_hits(db: Database, host: dict) -> dict:
    """Veraltete Programme als Lücken (für vulns.match_host)."""
    cfg = config(db)
    if not cfg["enabled"]:
        return {}
    hits: dict = {}
    where = "" if cfg["scope"] == "all" else " AND risky = 1"
    for r in db.query(f"SELECT * FROM app_updates WHERE host_id = ?{where}", (host["id"],)):
        adv_id = "APP-" + hashlib.sha1(f"{r['name']}|{r['available']}".encode()).hexdigest()[:12]
        url = ("https://winstall.app/apps/" + r["app_id"]) if r["source"] == "winget" and r["app_id"] else \
            (f"https://formulae.brew.sh/cask/{r['app_id']}" if r["app_id"] else "")
        db.execute("INSERT OR REPLACE INTO vuln_advisories(id, bucket, summary, cves, severity, published, modified, "
                   "url) VALUES(?, ?, ?, '', ?, ?, '', ?)",
                   (adv_id, BUCKET, f"{r['name']}: neuere Version {r['available']} verfügbar (installiert "
                                    f"{r['installed'] or '?'})"[:300], "important" if r["risky"] else "low",
                    time.strftime("%Y-%m-%d", time.gmtime(r["first_seen"])), url))
        hits[(adv_id, r["name"])] = {"advisory_id": adv_id, "package": r["name"], "source": BUCKET,
                                     "installed": r["installed"] or "?", "fixed": r["available"]}
    return hits


def outdated(db: Database, host_id: str | None = None) -> list[dict]:
    sql = ("SELECT a.*, h.hostname, h.os_id, h.role FROM app_updates a JOIN hosts h ON h.id = a.host_id"
           + (" WHERE a.host_id = ?" if host_id else "") + " ORDER BY a.risky DESC, a.name COLLATE NOCASE, h.hostname")
    return db.query(sql, (host_id,) if host_id else ())


def by_app(db: Database) -> list[dict]:
    """Flottenweit: je Programm die betroffenen Rechner."""
    groups: dict = {}
    for r in outdated(db):
        g = groups.setdefault(r["name"], {"name": r["name"], "risky": bool(r["risky"]), "available": r["available"],
                                          "source": r["source"], "hosts": []})
        g["hosts"].append({"id": r["host_id"], "hostname": r["hostname"], "installed": r["installed"],
                           "app_id": r["app_id"], "os_id": r["os_id"]})
    return sorted(groups.values(), key=lambda g: (not g["risky"], -len(g["hosts"]), g["name"].lower()))


NOTIFY_MAX = 8          # höchstens so viele Einzelmitteilungen je Erinnerung, der Rest als Sammelmitteilung


def reminder_items(db: Database, host_id: str, only: str | None = None) -> list[dict]:
    """Je Programm eine kurze Mitteilung (macOS kürzt lange Mitteilungen ab, Aufklappen geht bei Skript-Mitteilungen
    nicht): „Update: Firefox“ – „128.0 → 131.0 · bitte aktualisieren“. ``only``: nur dieses Programm."""
    apps = [r for r in outdated(db, host_id) if only is None or r["name"] == only]
    items = [{"title": f"Update: {r['name']}"[:80],
              "message": (f"{r['installed']} → {r['available']} · " if r.get("installed") and r.get("available")
                          else "") + "bitte aktualisieren"} for r in apps]
    if only is None:
        os_ups = [r["name"] for r in db.query("SELECT name FROM updates WHERE host_id = ? ORDER BY security DESC, name",
                                              (host_id,))]
        if os_ups:
            items.insert(0, {"title": "macOS-Update", "message": "Systemeinstellungen → Allgemein → Softwareupdate: "
                             + ", ".join(os_ups[:2]) + (" …" if len(os_ups) > 2 else "")})
    if len(items) > NOTIFY_MAX:
        rest = items[NOTIFY_MAX - 1:]
        items = items[:NOTIFY_MAX - 1] + [{"title": f"{len(rest)} weitere Updates",
                                           "message": ", ".join(i["title"].removeprefix("Update: ") for i in rest)}]
    return [{"title": i["title"][:80], "message": i["message"][:200]} for i in items]


def reminder_text(db: Database, host_id: str) -> str:
    """Mitteilung an den Mac-Benutzer: was bitte zu aktualisieren ist."""
    apps = [r["name"] for r in outdated(db, host_id)]
    os_ups = [r["name"] for r in db.query("SELECT name FROM updates WHERE host_id = ? ORDER BY security DESC, name",
                                          (host_id,))]
    parts = []
    if os_ups:
        parts.append("Systemeinstellungen → Softwareupdate: " + ", ".join(os_ups[:3]) + (" …" if len(os_ups) > 3 else ""))
    if apps:
        parts.append("Bitte aktualisieren: " + ", ".join(apps[:5]) + (" …" if len(apps) > 5 else ""))
    return " · ".join(parts)[:400]
