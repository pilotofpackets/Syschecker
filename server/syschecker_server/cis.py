"""CIS-Abgleich für Linux: OpenSCAP mit den CIS-Profilen von ComplianceAsCode (SCAP Security Guide).

Ablauf
------
1. **Prüfinhalt laden** (Admin, einmal und bei neuen Versionen): syschecker holt das Release-Archiv von
   ComplianceAsCode (``scap-security-guide-<version>.zip``, prüft SHA-512) oder nimmt ein hochgeladenes Archiv bzw.
   einen einzelnen Datastream (``ssg-<produkt>-ds.xml``). Je unterstütztem Produkt landen der Datastream (gzip) und
   ein Regel-Index (Titel, Beschreibung, Begründung, CIS-Nummer, Behebungs-Skript) in der Datenbank – damit gilt
   derselbe Stand auf allen syschecker-Servern.
2. **Abgleich** (Job ``cis_scan``, von Hand oder per Zeitplan): Der Agent installiert bei Bedarf ``openscap-scanner``,
   holt den Datastream für sein Produkt (Prüfsumme muss passen), führt ``oscap xccdf eval`` mit niedriger Priorität
   aus und schickt je Regel Ergebnis, Schwere und CIS-Nummer an ``POST /agent/cis``. Am System wird nichts geändert.
3. **Auswertung**: Erfüllungsgrad = erfüllt / (erfüllt + nicht erfüllt), Ausnahmen (je Host oder für alle) zählen
   nicht. Regeln, die seit dem letzten Abgleich nicht mehr erfüllt sind, lösen „CIS-Abgleich: Regel nicht mehr
   erfüllt“ aus.

Proxmox-Nodes sind ausgenommen (dort installiert syschecker nichts). Windows/macOS: eigener Grundschutz.
Die Inhalte von ComplianceAsCode sind keine offiziellen CIS-Benchmarks, bilden sie aber Regel für Regel ab
(Verweis auf die Nummer im Benchmark); für ein Audit zählt der Bericht mit Profil- und Inhaltsversion.
"""

from __future__ import annotations

import gzip
import hashlib
import io
import json
import logging
import os
import re
import tempfile
import threading
import time
import urllib.request
import xml.etree.ElementTree as ET
import zipfile

from . import dates, runlock, tlsctx, usertz
from .db import Database, now
from .plural import count as pl_count

log = logging.getLogger("syschecker.cis")

VERSION = "0.1.83"
RELEASE_URL = "https://github.com/ComplianceAsCode/content/releases/download/v{v}/scap-security-guide-{v}.zip"
RULE_PREFIX = "xccdf_org.ssgproject.content_rule_"
PROFILE_PREFIX = "xccdf_org.ssgproject.content_profile_"
VALUE_PREFIX = "xccdf_org.ssgproject.content_value_"
X = "{http://checklists.nist.gov/xccdf/1.2}"
RUNLOCK = "cis_import"
MAX_DS = 120 * 1024 * 1024                 # größter Datastream, den wir annehmen (entpackt)

# Betriebssystem (os_id, Version) -> Produkt in ComplianceAsCode
PRODUCTS = {
    ("ubuntu", "20.04"): "ubuntu2004", ("ubuntu", "22.04"): "ubuntu2204", ("ubuntu", "24.04"): "ubuntu2404",
    ("debian", "12"): "debian12", ("debian", "13"): "debian13",
    ("rhel", "8"): "rhel8", ("rhel", "9"): "rhel9", ("almalinux", "9"): "almalinux9",
}
PRODUCT_NAMES = {"ubuntu2004": "Ubuntu 20.04", "ubuntu2204": "Ubuntu 22.04", "ubuntu2404": "Ubuntu 24.04",
                 "debian12": "Debian 12", "debian13": "Debian 13", "rhel8": "RHEL 8", "rhel9": "RHEL 9",
                 "almalinux9": "AlmaLinux 9"}
# Profil-Kennungen: Ubuntu/Debian und RHEL-Familie heißen verschieden
PROFILES = {
    "deb": {(1, "server"): "cis_level1_server", (2, "server"): "cis_level2_server",
            (1, "workstation"): "cis_level1_workstation", (2, "workstation"): "cis_level2_workstation"},
    "rh": {(1, "server"): "cis_server_l1", (2, "server"): "cis",
           (1, "workstation"): "cis_workstation_l1", (2, "workstation"): "cis_workstation_l2"},
}
PROFILE_NAMES = {"cis_level1_server": "Level 1 Server", "cis_level2_server": "Level 2 Server",
                 "cis_level1_workstation": "Level 1 Workstation", "cis_level2_workstation": "Level 2 Workstation",
                 "cis_server_l1": "Level 1 Server", "cis": "Level 2 Server", "cis_workstation_l1": "Level 1 Workstation",
                 "cis_workstation_l2": "Level 2 Workstation"}
RESULTS = {"pass": "erfüllt", "fail": "nicht erfüllt", "notapplicable": "nicht anwendbar",
           "notchecked": "nicht automatisch prüfbar", "error": "Fehler", "unknown": "unbekannt",
           "informational": "nur Hinweis", "fixed": "behoben"}
SEVERITIES = {"high": "hoch", "medium": "mittel", "low": "niedrig", "unknown": "–"}
DEFAULTS = {"level": 1, "workstation_for_clients": True, "auto": True, "interval_days": 7, "hour": 2,
            "version": VERSION, "url": RELEASE_URL}

notifier = None                              # main setzt den Notifier (Meldung bei neuen Abweichungen)
_lock = threading.Lock()


# --------------------------------------------------------------------------
# Einstellungen
# --------------------------------------------------------------------------

def config(db: Database) -> dict:
    try:
        cfg = json.loads(db.get_setting("cis_config") or "{}")
    except ValueError:
        cfg = {}
    out = dict(DEFAULTS)
    out.update({k: cfg[k] for k in DEFAULTS if k in cfg})
    return out


def save_config(db: Database, level: int, workstation_for_clients: bool, auto: bool, interval_days: int, hour: int,
                version: str = "", url: str = "") -> dict:
    version = (version or VERSION).strip().lstrip("v")
    url = (url or RELEASE_URL).strip()
    if level not in (1, 2):
        raise ValueError("Level 1 oder 2")
    if not 1 <= int(interval_days) <= 90:
        raise ValueError("Abstand zwischen 1 und 90 Tagen")
    if not 0 <= int(hour) <= 23:
        raise ValueError("Uhrzeit zwischen 0 und 23")
    if not re.match(r"^\d+\.\d+\.\d+$", version):
        raise ValueError("Version wie 0.1.82 angeben")
    if not re.match(r"^https://[^\s]+$", url) or "{v}" not in url:
        raise ValueError("Adresse muss mit https:// beginnen und {v} für die Version enthalten")
    cfg = {"level": level, "workstation_for_clients": bool(workstation_for_clients), "auto": bool(auto),
           "interval_days": int(interval_days), "hour": int(hour), "version": version, "url": url}
    db.set_setting("cis_config", json.dumps(cfg))
    return config(db)


# --------------------------------------------------------------------------
# Produkt und Profil eines Hosts
# --------------------------------------------------------------------------

def product_for(host: dict) -> str:
    os_id = (host.get("os_id") or "").lower()
    version = str(host.get("os_version") or "")
    key = version if os_id == "ubuntu" else version.split(".")[0]
    return PRODUCTS.get((os_id, key), "")


def family(product: str) -> str:
    return "rh" if product.startswith(("rhel", "almalinux")) else "deb"


def profile_for(db: Database, host: dict, product: str) -> str:
    cfg = config(db)
    kind = "workstation" if cfg["workstation_for_clients"] and host.get("role") == "client" else "server"
    return PROFILES[family(product)][(int(cfg["level"]), kind)]


def eligibility(db: Database, host: dict) -> tuple[str, str, str]:
    """-> (produkt, profil, "") oder ("", "", Grund, warum nicht)"""
    if host.get("pve_node"):
        return "", "", "Proxmox-Node – geschützt: syschecker installiert und prüft dort nichts"
    if (host.get("os_id") or "") in ("windows", "macos", "ios", "ipados"):
        return "", "", "nur für Linux (Windows und macOS: Grundschutz)"
    product = product_for(host)
    if not product:
        return "", "", (f"{host.get('os_pretty') or host.get('os_id') or 'Dieses System'} wird noch nicht "
                        f"unterstützt (Ubuntu 22.04/24.04, Debian 12/13, RHEL 8/9, AlmaLinux 9)")
    row = db.one("SELECT profiles FROM cis_content WHERE product = ?", (product,))
    if not row:
        return product, "", f"Prüfinhalt für {PRODUCT_NAMES.get(product, product)} noch nicht geladen"
    profile = profile_for(db, host, product)
    if profile not in json.loads(row["profiles"] or "[]"):
        return product, profile, (f"Profil {PROFILE_NAMES.get(profile, profile)} fehlt im geladenen Inhalt für "
                                  f"{PRODUCT_NAMES.get(product, product)}")
    return product, profile, ""


def scan_params(db: Database, host: dict) -> dict:
    product, profile, reason = eligibility(db, host)
    if reason:
        raise ValueError(reason)
    row = db.one("SELECT sha256 FROM cis_content WHERE product = ?", (product,))
    return {"product": product, "profile": profile, "sha256": row["sha256"]}


def start_scan(db: Database, host: dict, user: str) -> int:
    """Job „CIS-Abgleich“ anlegen – nicht doppelt, wenn schon einer wartet oder läuft."""
    params = scan_params(db, host)
    open_job = db.one("SELECT id FROM jobs WHERE host_id = ? AND type = 'cis_scan' AND status IN "
                      "('pending', 'running') ORDER BY id DESC LIMIT 1", (host["id"],))
    if open_job:
        return int(open_job["id"])
    jid = db.create_job(host["id"], "cis_scan", params, created_by=user)
    db.audit(user, "cis.scan", f"{host.get('hostname')}: {params['profile']} ({params['product']})")
    return jid


# --------------------------------------------------------------------------
# Prüfinhalt: Archiv bzw. Datastream einlesen
# --------------------------------------------------------------------------

def _text(el) -> str:
    if el is None:
        return ""
    txt = "".join(el.itertext())
    lines = [ln.rstrip() for ln in txt.replace("\r", "").split("\n")]
    out, blank = [], False
    for ln in lines:
        if not ln.strip():
            blank = bool(out)
            continue
        if blank:
            out.append("")
        out.append(ln.strip() if not ln.startswith("    ") else ln)
        blank = False
    return "\n".join(out).strip()


def _fix_text(el, values: dict) -> str:
    """Behebungs-Skript; <sub idref="…value…"/> durch den Standardwert ersetzen."""
    parts = [el.text or ""]
    for child in el:
        if child.tag == X + "sub":
            parts.append(values.get(child.get("idref") or "", ""))
        parts.append(child.tail or "")
    return "".join(parts).strip()


def index_datastream(path: str) -> dict:
    """Datastream lesen: CIS-Profile und je Regel (die in einem CIS-Profil vorkommt) Titel, Beschreibung,
    Begründung, Schwere, CIS-Nummern und Shell-Behebung. -> {"version", "profiles": [...], "rules": {id: {...}}}
    Speicherschonend: alles außerhalb von Rule/Value/Profile (OVAL, OCIL, CPE …) wird sofort verworfen."""
    rules, fixes, values, profiles, version = {}, {}, {}, {}, ""
    keep = {X + "Rule", X + "Value", X + "Profile"}
    inside = 0
    for ev, el in ET.iterparse(path, events=("start", "end")):
        tag = el.tag
        if ev == "start":
            if tag in keep:
                inside += 1
            continue
        if tag == X + "Value":
            inside -= 1
            vals = el.findall(X + "value")
            default = next((v.text for v in vals if not v.get("selector")), None)
            if default is None and vals:
                default = vals[0].text
            values[el.get("id") or ""] = (default or "").strip()
            el.clear()
        elif tag == X + "Rule":
            inside -= 1
            rid = el.get("id") or ""
            fix = next((f for f in el.findall(X + "fix") if (f.get("system") or "") == "urn:xccdf:fix:script:sh"),
                       None)
            if fix is not None:
                fixes[rid] = ET.tostring(fix)       # Werte (<sub>) erst am Ende einsetzen – sie können später kommen
            rules[rid] = {
                "title": " ".join(_text(el.find(X + "title")).split()),
                "description": _text(el.find(X + "description"))[:4000],
                "rationale": _text(el.find(X + "rationale"))[:3000],
                "severity": el.get("severity") or "unknown",
                "cis": [r.text.strip() for r in el.findall(X + "reference")
                        if r.text and "cisecurity.org/benchmark" in (r.get("href") or "")][:6],
            }
            el.clear()
        elif tag == X + "Profile":
            inside -= 1
            pid = (el.get("id") or "").replace(PROFILE_PREFIX, "")
            if pid.startswith("cis"):
                profiles[pid] = {sel.get("idref") for sel in el.findall(X + "select") if sel.get("selected") == "true"}
            el.clear()
        elif tag == X + "version" and inside == 0 and not version:
            version = (el.text or "").strip()
        elif inside == 0:
            el.clear()
    selected = set().union(*profiles.values()) if profiles else set()
    out = {}
    for rid, r in rules.items():
        if rid not in selected:
            continue
        if rid in fixes:
            r["fix"] = _fix_text(ET.fromstring(fixes[rid]), values)[:8000]
        out[rid.replace(RULE_PREFIX, "")] = r
    return {"version": version[:30], "profiles": sorted(profiles), "rules": out}


def _store_product(db: Database, product: str, raw: bytes, version_hint: str, log_line) -> dict:
    with tempfile.NamedTemporaryFile(suffix=".xml") as tmp:
        tmp.write(raw)
        tmp.flush()
        idx = index_datastream(tmp.name)
    if not idx["profiles"]:
        log_line(f"{product}: kein CIS-Profil im Datastream – übersprungen")
        return {}
    sha = hashlib.sha256(raw).hexdigest()
    data = gzip.compress(raw, compresslevel=6)
    rules = gzip.compress(json.dumps(idx["rules"], separators=(",", ":")).encode())
    version = idx["version"] or version_hint
    db.execute("INSERT INTO cis_content(product, version, sha256, size, data, rules, profiles, imported_at) "
               "VALUES(?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT(product) DO UPDATE SET version = excluded.version, "
               "sha256 = excluded.sha256, size = excluded.size, data = excluded.data, rules = excluded.rules, "
               "profiles = excluded.profiles, imported_at = excluded.imported_at",
               (product, version, sha, len(raw), data, rules, json.dumps(idx["profiles"]), now()))
    log_line(f"{PRODUCT_NAMES.get(product, product)}: Inhalt {version}, {len(idx['rules'])} Regeln, Profile "
             f"{', '.join(idx['profiles'])} ({len(raw) // (1024 * 1024)} MB)")
    return {"product": product, "version": version, "rules": len(idx["rules"]), "profiles": idx["profiles"]}


def import_file(db: Database, path: str, name: str, version_hint: str = "", log_line=lambda _s: None) -> list[dict]:
    """Archiv (zip mit ssg-<produkt>-ds.xml) oder einzelner Datastream. Nur bekannte Produkte."""
    wanted = set(PRODUCT_NAMES)
    done = []
    if zipfile.is_zipfile(path):
        with zipfile.ZipFile(path) as zf:
            for info in zf.infolist():
                m = re.search(r"(?:^|/)ssg-([a-z0-9]+)-ds\.xml$", info.filename)
                if not m or m.group(1) not in wanted:
                    continue
                if info.file_size > MAX_DS:
                    log_line(f"{info.filename}: zu groß – übersprungen")
                    continue
                res = _store_product(db, m.group(1), zf.read(info), version_hint, log_line)
                if res:
                    done.append(res)
        if not done:
            raise ValueError("Im Archiv ist kein Datastream für ein unterstütztes System (ssg-ubuntu2404-ds.xml …)")
        return done
    m = re.search(r"ssg-([a-z0-9]+)-ds\.xml$", os.path.basename(name or ""))
    if not m or m.group(1) not in wanted:
        raise ValueError("Erwartet: scap-security-guide-<version>.zip oder ssg-<produkt>-ds.xml "
                         f"({', '.join(sorted(wanted))})")
    if os.path.getsize(path) > MAX_DS:
        raise ValueError("Datei zu groß")
    with open(path, "rb") as f:
        raw = f.read()
    if raw[:2] == b"\x1f\x8b":
        raw = gzip.decompress(raw)
    res = _store_product(db, m.group(1), raw, version_hint, log_line)
    if not res:
        raise ValueError("Der Datastream enthält kein CIS-Profil")
    return [res]


def _download(url: str, dest) -> None:
    req = urllib.request.Request(url, headers={"User-Agent": "syschecker"})
    with urllib.request.urlopen(req, timeout=120, context=tlsctx.context()) as r:   # noqa: S310 - Admin-URL
        size = 0
        while True:
            chunk = r.read(1024 * 1024)
            if not chunk:
                break
            size += len(chunk)
            if size > 600 * 1024 * 1024:
                raise ValueError("Download größer als 600 MB – abgebrochen")
            dest.write(chunk)


def download_and_import(db: Database, user: str = "", fetch=None) -> dict:
    """Release-Archiv laden, SHA-512 prüfen, einlesen. Als Server-Aufgabe (Jobs → Server) mit Protokoll.
    ``fetch(url, dest_file)`` ersetzt den Download (Tests)."""
    from . import tasks
    cfg = config(db)
    url = cfg["url"].replace("{v}", cfg["version"])
    if not _lock.acquire(blocking=False):
        raise ValueError("Der Prüfinhalt wird gerade geladen")
    try:
        if not runlock.acquire(db, RUNLOCK, ttl=3600):
            raise ValueError("Der Prüfinhalt wird gerade auf einem anderen syschecker-Server geladen")
        try:
            with tasks.track(db, "cis_content", f"CIS-Prüfinhalt {cfg['version']} laden", user) as tid:
                def note(s):
                    tasks.log_line(db, tid, s)
                fetch = fetch or _download
                note(f"Lade {url}")
                with tempfile.NamedTemporaryFile(suffix=".zip") as tmp:
                    fetch(url, tmp)
                    tmp.flush()
                    with io.BytesIO() as sumfile:
                        fetch(url + ".sha512", sumfile)
                        expected = sumfile.getvalue().decode("ascii", "replace").split()[0].lower() \
                            if sumfile.getvalue().strip() else ""
                    h = hashlib.sha512()
                    tmp.seek(0)
                    for chunk in iter(lambda: tmp.read(1024 * 1024), b""):
                        h.update(chunk)
                    if not re.match(r"^[0-9a-f]{128}$", expected) or h.hexdigest() != expected:
                        raise ValueError("SHA-512 des Archivs passt nicht zur Prüfsumme des Releases – verworfen")
                    note("SHA-512 geprüft")
                    done = import_file(db, tmp.name, os.path.basename(url), cfg["version"], note)
                db.audit(user or "syschecker", "cis.content", f"{cfg['version']}: {', '.join(d['product'] for d in done)}")
                note(f"{pl_count(len(done), 'System|Systeme')} bereit")
                return {"version": cfg["version"], "products": done, "task_id": tid}
        finally:
            runlock.release(db, RUNLOCK)
    finally:
        _lock.release()


def upload_and_import(db: Database, path: str, name: str, user: str) -> dict:
    from . import tasks
    with tasks.track(db, "cis_content", f"CIS-Prüfinhalt hochgeladen ({name})", user) as tid:
        done = import_file(db, path, name, "", lambda s: tasks.log_line(db, tid, s))
        db.audit(user, "cis.content", f"Upload {name}: {', '.join(d['product'] for d in done)}")
        return {"products": done, "task_id": tid}


def content(db: Database) -> list[dict]:
    rows = db.query("SELECT product, version, sha256, size, profiles, imported_at FROM cis_content ORDER BY product")
    for r in rows:
        r["name"] = PRODUCT_NAMES.get(r["product"], r["product"])
        r["profiles"] = json.loads(r["profiles"] or "[]")
    return rows


def content_blob(db: Database, product: str) -> bytes | None:
    row = db.one("SELECT data FROM cis_content WHERE product = ?", (product,))
    return bytes(row["data"]) if row and row["data"] is not None else None


def remove_content(db: Database, product: str, user: str) -> bool:
    ok = db.execute("DELETE FROM cis_content WHERE product = ?", (product,)).rowcount > 0
    if ok:
        db.audit(user, "cis.content.remove", product)
    return ok


def rule_index(db: Database, product: str) -> dict:
    row = db.one("SELECT rules FROM cis_content WHERE product = ?", (product,))
    if not row or row["rules"] is None:
        return {}
    try:
        return json.loads(gzip.decompress(bytes(row["rules"])))
    except (OSError, ValueError):
        return {}


def rule_detail(db: Database, product: str, rule: str) -> dict | None:
    r = rule_index(db, product).get(rule)
    if r is None:
        return None
    return dict(r, id=rule, product=product, severity_label=SEVERITIES.get(r.get("severity"), r.get("severity")))


# --------------------------------------------------------------------------
# Ergebnisse
# --------------------------------------------------------------------------

def _clean_rules(rules) -> list[dict]:
    out = []
    for r in rules if isinstance(rules, list) else []:
        if not isinstance(r, dict):
            continue
        rid = str(r.get("id") or "")
        res = str(r.get("r") or "")
        if not re.match(r"^[A-Za-z0-9_.-]{1,120}$", rid) or res not in RESULTS:
            continue
        out.append({"id": rid, "t": str(r.get("t") or "")[:200], "r": res,
                    "s": str(r.get("s") or "") if str(r.get("s") or "") in SEVERITIES else "unknown",
                    "c": [str(c)[:20] for c in (r.get("c") or []) if isinstance(c, str)][:4]})
        if len(out) >= 2000:
            break
    return out


def store_result(db: Database, host: dict, data: dict) -> dict:
    """Ergebnis des Agents speichern; neue Abweichungen melden. -> Zusammenfassung"""
    product = str(data.get("product") or "")
    profile = str(data.get("profile") or "")
    if product not in PRODUCT_NAMES or not re.match(r"^[a-z0-9_]{2,40}$", profile):
        raise ValueError("Produkt oder Profil unbekannt")
    rules = _clean_rules(data.get("rules"))
    if not rules:
        raise ValueError("Ergebnis ohne Regeln")
    counts: dict[str, int] = {}
    for r in rules:
        counts[r["r"]] = counts.get(r["r"], 0) + 1
    before = {r["id"] for r in _rules_of(db, host["id"]) if r["r"] == "pass"}
    try:
        job_id = int(data.get("job_id") or 0) or None
    except (TypeError, ValueError):
        job_id = None
    ts = now()
    db.execute("INSERT INTO cis_results(host_id, scanned_at, product, profile, version, duration, job_id, counts_json, "
               "rules_json) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT(host_id) DO UPDATE SET "
               "scanned_at = excluded.scanned_at, product = excluded.product, profile = excluded.profile, "
               "version = excluded.version, duration = excluded.duration, job_id = excluded.job_id, "
               "counts_json = excluded.counts_json, rules_json = excluded.rules_json",
               (host["id"], ts, product, profile, str(data.get("version") or "")[:30],
                int(data.get("duration") or 0) or None, job_id, json.dumps(counts),
                json.dumps(rules, separators=(",", ":"))))
    summary = host_summary(db, host["id"])
    db.execute("INSERT INTO cis_history(host_id, scanned_at, profile, passed, failed) VALUES(?, ?, ?, ?, ?)",
               (host["id"], ts, profile, summary["passed"], summary["failed"]))
    db.execute("DELETE FROM cis_history WHERE host_id = ? AND scanned_at < ?", (host["id"], ts - 400 * 86400))
    excepted = exceptions_for(db, host["id"])
    newly = [r for r in rules if r["r"] == "fail" and r["id"] in before and r["id"] not in excepted]
    if newly and notifier is not None:
        notifier.emit("cis_regression",
                      f"{host.get('hostname')}: CIS-Abgleich – {pl_count(len(newly), 'Regel|Regeln')} nicht mehr erfüllt",
                      "\n    ".join(f"{', '.join(r['c']) or '–'} {r['t']}" for r in newly[:10]), host)
    return summary


def _rules_of(db: Database, host_id: str) -> list[dict]:
    row = db.one("SELECT rules_json FROM cis_results WHERE host_id = ?", (host_id,))
    try:
        return json.loads(row["rules_json"]) if row else []
    except ValueError:
        return []


def _cis_key(r: dict) -> tuple:
    nums = r.get("c") or []
    first = nums[0] if nums else "99"
    return tuple(int(x) if x.isdigit() else 999 for x in re.findall(r"\d+", first)) + (r.get("id") or "",)


def host_summary(db: Database, host_id: str, with_rules: bool = False) -> dict:
    row = db.one("SELECT * FROM cis_results WHERE host_id = ?", (host_id,))
    if not row:
        return {"scanned": False, "passed": 0, "failed": 0, "score": None}
    rules = _rules_of(db, host_id)
    excepted = exceptions_for(db, host_id)
    passed = sum(1 for r in rules if r["r"] == "pass" and r["id"] not in excepted)
    failed = sum(1 for r in rules if r["r"] == "fail" and r["id"] not in excepted)
    out = {"scanned": True, "scanned_at": row["scanned_at"], "product": row["product"],
           "product_name": PRODUCT_NAMES.get(row["product"], row["product"]), "profile": row["profile"],
           "profile_name": PROFILE_NAMES.get(row["profile"], row["profile"]), "version": row["version"],
           "duration": row["duration"], "job_id": row["job_id"], "counts": json.loads(row["counts_json"] or "{}"),
           "passed": passed, "failed": failed, "excepted": sum(1 for r in rules if r["id"] in excepted),
           "score": round(passed * 100 / (passed + failed), 1) if passed + failed else None}
    if with_rules:
        items = []
        for r in sorted(rules, key=_cis_key):
            exc = excepted.get(r["id"])
            items.append({"id": r["id"], "title": r["t"], "result": r["r"],
                          "result_label": RESULTS.get(r["r"], r["r"]), "severity": r["s"],
                          "severity_label": SEVERITIES.get(r["s"], r["s"]), "cis": r["c"],
                          "excepted": bool(exc), "exception": exc})
        out["rules"] = items
    return out


def history(db: Database, host_id: str, limit: int = 60) -> list[dict]:
    rows = db.query("SELECT scanned_at, profile, passed, failed FROM cis_history WHERE host_id = ? "
                    "ORDER BY scanned_at DESC, id DESC LIMIT ?", (host_id, limit))
    for r in rows:
        total = r["passed"] + r["failed"]
        r["score"] = round(r["passed"] * 100 / total, 1) if total else None
    return list(reversed(rows))


def fleet(db: Database) -> list[dict]:
    """Je Linux-Host: Stand des Abgleichs oder warum keiner möglich ist."""
    hosts = db.query("SELECT id, hostname, os_id, os_version, os_pretty, role, pve_node, last_seen FROM hosts "
                     "WHERE COALESCE(os_id, '') NOT IN ('windows', 'macos', 'ios', 'ipados') ORDER BY hostname")
    running = {r["host_id"]: r for r in db.query(
        "SELECT host_id, MAX(id) AS id, MAX(status) AS status FROM jobs WHERE type = 'cis_scan' "
        "AND status IN ('pending', 'running') GROUP BY host_id")}
    out = []
    for h in hosts:
        s = host_summary(db, h["id"])
        product, profile, reason = eligibility(db, h)
        out.append(dict(s, host_id=h["id"], hostname=h["hostname"], os_pretty=h["os_pretty"] or h["os_id"] or "",
                        role=h["role"], eligible=not reason, reason=reason, target_profile=profile,
                        target_profile_name=PROFILE_NAMES.get(profile, profile), pve_node=bool(h["pve_node"]),
                        job=running.get(h["id"])))
    return out


def top_failing(db: Database, limit: int = 15) -> list[dict]:
    """Regeln, die auf den meisten Hosts nicht erfüllt sind (Ausnahmen zählen nicht)."""
    counter: dict[str, dict] = {}
    for row in db.query("SELECT host_id FROM cis_results"):
        excepted = exceptions_for(db, row["host_id"])
        for r in _rules_of(db, row["host_id"]):
            if r["r"] != "fail" or r["id"] in excepted:
                continue
            c = counter.setdefault(r["id"], {"id": r["id"], "title": r["t"], "cis": r["c"], "severity": r["s"],
                                             "hosts": 0})
            c["hosts"] += 1
    rows = sorted(counter.values(), key=lambda c: (-c["hosts"], _cis_key({"c": c["cis"], "id": c["id"]})))
    for r in rows:
        r["severity_label"] = SEVERITIES.get(r["severity"], r["severity"])
    return rows[:limit]


# --------------------------------------------------------------------------
# Ausnahmen
# --------------------------------------------------------------------------

def exceptions_for(db: Database, host_id: str) -> dict:
    """Regel -> {reason, created_by, created_at, scope} (Host-Ausnahme vor globaler)."""
    out = {}
    for r in db.query("SELECT host_id, rule, reason, created_by, created_at FROM cis_exceptions "
                      "WHERE host_id IN ('', ?) ORDER BY host_id", (host_id,)):
        out[r["rule"]] = {"reason": r["reason"], "created_by": r["created_by"], "created_at": r["created_at"],
                          "scope": "host" if r["host_id"] else "all"}
    return out


def set_exception(db: Database, host_id: str, rule: str, reason: str, user: str) -> None:
    reason = (reason or "").strip()
    if not re.match(r"^[A-Za-z0-9_.-]{1,120}$", rule or ""):
        raise ValueError("Regel ungültig")
    if len(reason) < 3:
        raise ValueError("Bitte eine Begründung angeben")
    db.execute("INSERT INTO cis_exceptions(host_id, rule, reason, created_by, created_at) VALUES(?, ?, ?, ?, ?) "
               "ON CONFLICT(host_id, rule) DO UPDATE SET reason = excluded.reason, created_by = excluded.created_by, "
               "created_at = excluded.created_at", (host_id or "", rule, reason[:500], user, now()))
    db.audit(user, "cis.exception", f"{host_id or 'alle Hosts'}: {rule} – {reason[:200]}")


def remove_exception(db: Database, host_id: str, rule: str, user: str) -> bool:
    ok = db.execute("DELETE FROM cis_exceptions WHERE host_id = ? AND rule = ?", (host_id or "", rule)).rowcount > 0
    if ok:
        db.audit(user, "cis.exception.remove", f"{host_id or 'alle Hosts'}: {rule}")
    return ok


def global_exceptions(db: Database) -> list[dict]:
    return db.query("SELECT rule, reason, created_by, created_at FROM cis_exceptions WHERE host_id = '' ORDER BY rule")


# --------------------------------------------------------------------------
# Bericht (CSV) und Zeitplan
# --------------------------------------------------------------------------

def csv_rows(db: Database, host_id: str | None = None) -> list[list]:
    head = ["Host", "System", "Profil", "Inhalt", "Geprüft", "CIS-Nr.", "Regel", "Kennung", "Schwere", "Ergebnis",
            "Ausnahme"]
    rows = [head]
    hosts = db.query("SELECT h.id, h.hostname FROM cis_results c JOIN hosts h ON h.id = c.host_id "
                     + ("WHERE h.id = ? " if host_id else "") + "ORDER BY h.hostname", (host_id,) if host_id else ())
    for h in hosts:
        s = host_summary(db, h["id"], with_rules=True)
        when = dates.moment(usertz.local(s["scanned_at"])) if s["scanned_at"] else "–"
        for r in s["rules"]:
            rows.append([h["hostname"], s["product_name"], s["profile_name"], s["version"], when,
                         " ".join(r["cis"]), r["title"], r["id"], r["severity_label"], r["result_label"],
                         (r["exception"] or {}).get("reason", "")])
    return rows


def due_hosts(db: Database, at: float | None = None) -> list[dict]:
    cfg = config(db)
    at = at or time.time()
    out = []
    last = {r["host_id"]: r["scanned_at"] for r in db.query("SELECT host_id, scanned_at FROM cis_results")}
    for h in db.query("SELECT id, hostname, os_id, os_version, os_pretty, role, pve_node, last_seen FROM hosts "
                      "WHERE COALESCE(os_id, '') NOT IN ('windows', 'macos', 'ios', 'ipados') AND pve_node = 0"):
        if not h["last_seen"] or at - h["last_seen"] > 3 * 86400:
            continue                                  # offline – kommt dran, wenn er wieder da ist
        if at - last.get(h["id"], 0) < cfg["interval_days"] * 86400 - 3600:
            continue
        if eligibility(db, h)[2]:
            continue
        out.append(h)
    return out


def scheduled_task(db: Database):
    """Einmal am Tag zur eingestellten Stunde: fällige Linux-Hosts prüfen (nicht doppelt, nie Proxmox-Nodes)."""
    state = {"day": ""}

    def cis_tick(at: float) -> None:
        cfg = config(db)
        if not cfg["auto"] or not db.one("SELECT 1 AS x FROM cis_content LIMIT 1"):
            return
        lt = usertz.local(at, usertz.server_zone(db))       # Uhrzeit wie im Zeitplan: Zeitzone des Servers
        day = lt.strftime("%Y-%m-%d")
        if lt.hour != cfg["hour"] or state["day"] == day:
            return
        if not runlock.acquire(db, "cis_schedule", ttl=1800):
            return                                    # anderer syschecker-Server plant gerade
        try:
            state["day"] = day
            for h in due_hosts(db, at):
                try:
                    start_scan(db, h, "Zeitplan (CIS)")
                except ValueError:
                    continue
        finally:
            runlock.release(db, "cis_schedule")
    return cis_tick
