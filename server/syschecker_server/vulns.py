"""Abgleich installierter Pakete mit Sicherheitsmeldungen der Distributionen (OSV-Format).

Quelle: https://osv.dev – deren Daten-Bucket enthält pro Ökosystem alle Meldungen als JSON plus eine
`modified_id.csv` (neueste zuerst). syschecker lädt nur **Fix-Meldungen** der Distributionen (USN, DSA/DLA,
RLSA, ALSA, SUSE-SU/openSUSE-SU), beim ersten Mal alle, danach nur geänderte. Ohne Internet: einen internen
Spiegel mit derselben Struktur angeben (https://… oder file:///…).

Abgeglichen wird über das **Quellpaket** und dessen Version (so wie die Distributionen ihre Meldungen
schreiben). Treffer = installierte Version ist älter als die in der Meldung genannte korrigierte Version.

Nicht abgedeckt (keine OSV-Daten): Fedora, Arch Linux, Red Hat Enterprise Linux (RHEL-Daten haben ein
anderes Schema; Rocky/Alma decken dieselben Pakete ab).

Windows: kein Abgleich mit OSV – jede fehlende Sicherheitsaktualisierung ist eine Lücke, mit den CVE-Nummern und dem
Schweregrad, die Windows Update dazu meldet (Agent ab 0.10.0-win).
"""

from __future__ import annotations

import hashlib
import json
import logging
import re
import threading
import time
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import quote

from . import runlock, tlsctx, versions
from .db import Database, now, update_counts

log = logging.getLogger("syschecker.vulns")

DEFAULT_URL = "https://osv-vulnerabilities.storage.googleapis.com"
# OSV-Bucket -> berücksichtigte Meldungen (nur Fix-Meldungen, keine offenen CVE-Einträge)
BUCKETS = {
    "Ubuntu": ("USN-",),
    "Debian": ("DSA-", "DLA-", "DTSA-"),
    "Rocky Linux": ("RLSA-",),
    "AlmaLinux": ("ALSA-",),
    "SUSE": ("SUSE-SU-", "openSUSE-SU-"),
    "openSUSE": ("openSUSE-SU-", "SUSE-SU-"),
}
ID_RE = re.compile(r"^[A-Za-z]+-[A-Za-z0-9:._-]+$")
SEVERITY_RE = re.compile(r"^(Critical|Important|Moderate|Low)\b", re.I)
SEVERITY_ORDER = {"critical": 4, "important": 3, "high": 3, "moderate": 2, "medium": 2, "low": 1, "": 0}


# --------------------------------------------------------------------------
# Hosts -> Ökosysteme
# --------------------------------------------------------------------------

def ecosystems_for(host: dict) -> tuple[list[str], list[str], str] | None:
    """(SQL-LIKE-Muster für Ökosysteme, OSV-Buckets, Versionsvergleich deb|rpm) oder None (keine Daten)."""
    os_id = (host.get("os_id") or "").lower()
    ver = (host.get("os_version") or "").strip()
    major = ver.split(".")[0]
    if os_id == "ubuntu" and re.match(r"^\d+\.\d+$", ver):
        lts = ver.endswith(".04") and int(major) % 2 == 0
        return [f"Ubuntu:{ver}:LTS" if lts else f"Ubuntu:{ver}"], ["Ubuntu"], "deb"
    if os_id == "debian" and major.isdigit():
        return [f"Debian:{major}"], ["Debian"], "deb"
    if os_id == "rocky" and major.isdigit():
        return [f"Rocky Linux:{major}"], ["Rocky Linux"], "rpm"
    if os_id == "almalinux" and major.isdigit():
        return [f"AlmaLinux:{major}"], ["AlmaLinux"], "rpm"
    if os_id in ("sles", "sled", "sles_sap") and major.isdigit():
        sp = ver.split(".")[1] if "." in ver else "0"
        suffix = f"{major} SP{sp}" if sp != "0" else major
        return [f"SUSE:Linux Enterprise % {suffix}", f"SUSE:Linux Enterprise {suffix}"], ["SUSE"], "rpm"
    if os_id == "opensuse-leap" and ver:
        return [f"openSUSE:Leap {ver}"], ["SUSE", "openSUSE"], "rpm"
    if os_id in ("opensuse-tumbleweed", "opensuse-slowroll"):
        return ["openSUSE:Tumbleweed"], ["openSUSE"], "rpm"
    return None


def covered(host: dict) -> bool:
    """Gibt es für diesen Host Lücken-Daten? (OSV-Ökosystem, Windows Update oder Apple-Softwareupdate)"""
    return (host.get("os_id") or "") in ("windows", "macos") or ecosystems_for(host) is not None


# --------------------------------------------------------------------------
# Einlesen
# --------------------------------------------------------------------------

def _cves(doc: dict) -> list[str]:
    ids = list(doc.get("aliases") or []) + list(doc.get("upstream") or []) + list(doc.get("related") or [])
    return sorted({i for i in ids if isinstance(i, str) and i.startswith("CVE-")})


def _severity(doc: dict) -> str:
    m = SEVERITY_RE.match(doc.get("summary") or "")
    if m:
        return m.group(1).lower()
    for s in doc.get("severity") or []:
        if s.get("type") in ("Ubuntu", "Debian") and isinstance(s.get("score"), str):
            return s["score"].lower()
    return ""


def parse_advisory(doc: dict, bucket: str) -> tuple[dict, list[tuple]]:
    """OSV-Dokument -> (Meldung, [(ökosystem, quellpaket, introduced, fixed)])."""
    url = next((r.get("url") for r in doc.get("references") or [] if r.get("type") == "ADVISORY"), "") or \
        next((r.get("url") for r in doc.get("references") or []), "")
    adv = {"id": doc["id"], "bucket": bucket, "summary": (doc.get("summary") or doc.get("details") or "")[:300],
           "cves": ",".join(_cves(doc)), "severity": _severity(doc), "published": doc.get("published") or "",
           "modified": doc.get("modified") or "", "url": url or f"https://osv.dev/vulnerability/{doc['id']}"}
    rows = []
    for a in doc.get("affected") or []:
        pkg = a.get("package") or {}
        eco, name = pkg.get("ecosystem"), pkg.get("name")
        if not eco or not name:
            continue
        for r in a.get("ranges") or []:
            if r.get("type") != "ECOSYSTEM":
                continue
            introduced = "0"
            for ev in r.get("events") or []:
                if "introduced" in ev:
                    introduced = ev["introduced"]
                elif "fixed" in ev:
                    rows.append((eco, name, introduced, ev["fixed"]))
    return adv, rows


def store_advisory(db: Database, adv: dict, rows: list[tuple]) -> None:
    with db.tx() as c:
        c.execute("INSERT OR REPLACE INTO vuln_advisories(id, bucket, summary, cves, severity, published, modified, "
                  "url) VALUES(:id, :bucket, :summary, :cves, :severity, :published, :modified, :url)", adv)
        c.execute("DELETE FROM vuln_packages WHERE advisory_id = ?", (adv["id"],))
        c.executemany("INSERT OR IGNORE INTO vuln_packages(advisory_id, ecosystem, package, introduced, fixed) "
                      "VALUES(?, ?, ?, ?, ?)", [(adv["id"],) + r for r in rows])


# --------------------------------------------------------------------------
# Synchronisation
# --------------------------------------------------------------------------

def config(db: Database, settings=None) -> dict:
    return {"enabled": db.get_setting("vuln_enabled") or "1",
            "url": (db.get_setting("vuln_url") or getattr(settings, "osv_url", "") or DEFAULT_URL).rstrip("/")}


def _http_get(url: str, timeout: int = 60) -> bytes:
    req = urllib.request.Request(url, headers={"User-Agent": "syschecker"})
    with urllib.request.urlopen(req, timeout=timeout, context=tlsctx.context()) as resp:
        return resp.read()


def needed_buckets(db: Database) -> list[str]:
    out = []
    for h in db.list_hosts():
        eco = ecosystems_for(h)
        for b in (eco[1] if eco else []):
            if b not in out:
                out.append(b)
    return out


_lock = threading.Lock()
RUNLOCK = "vulns:sync"


def sync(db: Database, settings=None, buckets: list[str] | None = None, fetch=None, workers: int = 16) -> dict:
    """Lädt neue/geänderte Meldungen. Liefert {bucket: anzahl} bzw. Fehlertext."""
    fetch = fetch or _http_get
    base = config(db, settings)["url"]
    result: dict = {}
    for bucket in buckets if buckets is not None else needed_buckets(db):
        prefixes = BUCKETS[bucket]
        row = db.one("SELECT last_modified, retry FROM vuln_sync WHERE bucket = ?", (bucket,))
        last = (row or {}).get("last_modified") or ""
        retry = [i for i in json.loads((row or {}).get("retry") or "[]") if isinstance(i, str) and ID_RE.match(i)]
        try:
            index = fetch(f"{base}/{quote(bucket)}/modified_id.csv").decode("utf-8", "replace")
        except (OSError, urllib.error.URLError, ValueError) as e:
            _record(db, bucket, None, 0, f"Index nicht ladbar: {e}")
            result[bucket] = f"Fehler: {e}"
            continue
        todo, newest = [], ""
        for line in index.splitlines():
            ts, _, aid = line.partition(",")
            ts, aid = ts.strip(), aid.strip()
            if not ts or not aid:
                continue
            newest = newest or ts
            if last and ts <= last:
                break          # Datei ist absteigend nach Änderung sortiert
            if aid.startswith(prefixes) and ID_RE.match(aid):
                todo.append(aid)
        todo += [i for i in retry if i not in todo]

        def load(aid: str):
            url = f"{base}/{quote(bucket)}/{quote(aid)}.json"
            for attempt in range(3):
                try:
                    return aid, json.loads(fetch(url))
                except urllib.error.HTTPError as e:
                    if e.code == 404:
                        return aid, None          # zurückgezogen: überspringen
                    err = e
                except (OSError, urllib.error.URLError, ValueError) as e:
                    err = e
                time.sleep(attempt + 1)
            return aid, err

        failed: list[str] = []
        stored = 0
        with ThreadPoolExecutor(max_workers=workers) as pool:
            for aid, doc in pool.map(load, todo):
                if doc is None:
                    continue
                if isinstance(doc, Exception) or not isinstance(doc, dict) or "id" not in doc:
                    failed.append(aid)
                    continue
                adv, rows = parse_advisory(doc, bucket)
                store_advisory(db, adv, rows)
                stored += 1
        # Stand fortschreiben; Fehlgeschlagene werden beim nächsten Abgleich erneut geladen
        _record(db, bucket, newest or None, stored,
                f"{len(failed)} Meldung(en) nicht ladbar – werden beim nächsten Abgleich erneut versucht"
                if failed else "", failed)
        result[bucket] = stored
    db.set_setting("vuln_last_sync", str(now()))
    return result


def _record(db: Database, bucket: str, last_modified: str | None, count: int, error: str,
            retry: list[str] | None = None) -> None:
    db.execute("INSERT INTO vuln_sync(bucket, last_modified, last_sync, fetched, error, retry) VALUES(?, ?, ?, ?, ?, ?) "
               "ON CONFLICT(bucket) DO UPDATE SET last_modified = COALESCE(excluded.last_modified, last_modified), "
               "last_sync = excluded.last_sync, fetched = excluded.fetched, error = excluded.error, "
               "retry = CASE WHEN excluded.last_modified IS NULL THEN retry ELSE excluded.retry END",
               (bucket, last_modified, now(), count, error, json.dumps(retry or [])))


def sync_and_match(db: Database, settings, notifier=None) -> None:
    # Sperre in der Datenbank: läuft auch nur einmal, wenn mehrere Prozesse oder Server ihn anstoßen
    if not _lock.acquire(blocking=False):
        return
    try:
        if not runlock.acquire(db, RUNLOCK):
            return
        try:
            sync(db, settings)
            new = match_all(db)
            if notifier is not None:
                notify_new(notifier, db, new)
        except Exception:  # noqa: BLE001 - Hintergrund-Thread
            log.exception("Abgleich der Sicherheitsmeldungen")
        finally:
            runlock.release(db, RUNLOCK)
    finally:
        _lock.release()


def start_background(db: Database, settings, notifier=None) -> bool:
    if running(db):
        return False
    threading.Thread(target=sync_and_match, args=(db, settings, notifier), name="vuln-sync", daemon=True).start()
    return True


def running(db: Database) -> bool:
    """Läuft gerade ein Abgleich – in irgendeinem Prozess oder auf irgendeinem syschecker-Server?"""
    return _lock.locked() or runlock.held(db, RUNLOCK)


def scheduled_task(db: Database, settings, notifier=None):
    def vuln_sync_if_due(now_ts: float) -> None:
        if config(db, settings)["enabled"] != "1" or running():
            return
        last = int(db.get_setting("vuln_last_sync") or 0)
        if now_ts - last >= 24 * 3600 and needed_buckets(db):
            start_background(db, settings, notifier)
    return vuln_sync_if_due


# --------------------------------------------------------------------------
# Abgleich
# --------------------------------------------------------------------------

WINDOWS_BUCKET = "Windows Update"
KB_RE = re.compile(r"^KB\d{6,8}$")


def _windows_hits(db: Database, host: dict) -> dict:
    """Windows: jede fehlende Sicherheitsaktualisierung ist eine Lücke (Meldung = KB mit CVEs und Schweregrad von
    Microsoft, so wie Windows Update sie liefert). Behoben, sobald das Update installiert ist."""
    hits: dict = {}
    for u in db.query("SELECT name, new_version, cves, severity, first_seen FROM updates WHERE host_id = ? "
                      "AND security = 1", (host["id"],)):
        kb = u["new_version"] if KB_RE.match(u["new_version"] or "") else ""
        adv_id = kb or "WU-" + hashlib.sha1(u["name"].encode()).hexdigest()[:12]
        db.execute("INSERT OR REPLACE INTO vuln_advisories(id, bucket, summary, cves, severity, published, modified, "
                   "url) VALUES(?, ?, ?, ?, ?, ?, ?, ?)",
                   (adv_id, WINDOWS_BUCKET, u["name"][:300], u["cves"] or "", (u["severity"] or "").lower(),
                    time.strftime("%Y-%m-%d", time.gmtime(u["first_seen"] or time.time())), "",
                    f"https://support.microsoft.com/help/{kb[2:]}" if kb else "https://www.catalog.update.microsoft.com/"))
        hits[(adv_id, u["name"])] = {"advisory_id": adv_id, "package": u["name"], "source": WINDOWS_BUCKET,
                                     "installed": "fehlt", "fixed": kb or "Windows Update"}
    return hits


MAC_BUCKET = "Apple Softwareupdate"
APPLE_SECURITY_URL = "https://support.apple.com/de-de/100100"


def _macos_hits(db: Database, host: dict) -> dict:
    """macOS: jedes ausstehende Sicherheitsupdate (empfohlen, Sicherheits-Antwort, XProtect, macOS) ist eine Lücke.
    Apple liefert über softwareupdate keine CVEs – die stehen in den Apple-Sicherheitshinweisen."""
    hits: dict = {}
    for u in db.query("SELECT name, new_version, first_seen FROM updates WHERE host_id = ? AND security = 1",
                      (host["id"],)):
        adv_id = "APPLE-" + hashlib.sha1(u["name"].encode()).hexdigest()[:12]
        db.execute("INSERT OR REPLACE INTO vuln_advisories(id, bucket, summary, cves, severity, published, modified, "
                   "url) VALUES(?, ?, ?, '', '', ?, '', ?)",
                   (adv_id, MAC_BUCKET, u["name"][:300],
                    time.strftime("%Y-%m-%d", time.gmtime(u["first_seen"] or time.time())), APPLE_SECURITY_URL))
        hits[(adv_id, u["name"])] = {"advisory_id": adv_id, "package": u["name"], "source": MAC_BUCKET,
                                     "installed": "fehlt", "fixed": u["new_version"] or "Softwareupdate"}
    return hits


def match_host(db: Database, host: dict) -> list[dict]:
    """Treffer für einen Host neu berechnen und speichern. Liefert neu hinzugekommene Treffer."""
    eco = ecosystems_for(host)
    old = {(r["advisory_id"], r["package"]): r for r in
           db.query("SELECT * FROM vuln_hits WHERE host_id = ?", (host["id"],))}
    os_id = host.get("os_id") or ""
    hits: dict = _windows_hits(db, host) if os_id == "windows" else _macos_hits(db, host) if os_id == "macos" else {}
    if os_id in ("windows", "macos"):
        from . import appupdates
        hits.update(appupdates.vuln_hits(db, host))
    if eco:
        patterns, _, flavor = eco
        where = " OR ".join("ecosystem LIKE ?" for _ in patterns)
        candidates: dict = {}
        for r in db.query(f"SELECT advisory_id, package, introduced, fixed FROM vuln_packages WHERE {where}",
                          tuple(patterns)):
            candidates.setdefault(r["package"], []).append(r)
        if candidates:
            for p in db.query("SELECT name, version, source, source_version FROM packages WHERE host_id = ?",
                              (host["id"],)):
                src = p["source"] or p["name"]
                ver = p["source_version"] or p["version"]
                for c in candidates.get(src, ()):
                    try:
                        if c["introduced"] not in ("0", "") and versions.compare(ver, c["introduced"], flavor) < 0:
                            continue
                        if versions.compare(ver, c["fixed"], flavor) >= 0:
                            continue
                    except (ValueError, TypeError):
                        continue
                    key = (c["advisory_id"], p["name"])
                    if key not in hits or versions.compare(c["fixed"], hits[key]["fixed"], flavor) > 0:
                        hits[key] = {"advisory_id": c["advisory_id"], "package": p["name"], "source": src,
                                     "installed": p["version"], "fixed": c["fixed"]}
    with db.tx() as c:
        c.execute("DELETE FROM vuln_hits WHERE host_id = ?", (host["id"],))
        c.executemany("INSERT INTO vuln_hits(host_id, advisory_id, package, source, installed, fixed, first_seen) "
                      "VALUES(?, ?, ?, ?, ?, ?, ?)",
                      [(host["id"], h["advisory_id"], h["package"], h["source"], h["installed"], h["fixed"],
                        old[k]["first_seen"] if k in old else now()) for k, h in hits.items()])
        c.execute("UPDATE hosts SET vuln_count = ? WHERE id = ?",
                  (len({h["advisory_id"] for h in hits.values()}), host["id"]))
        # gestaffelt zurückgehaltene Updates zählen nur mit, wenn sie eine bekannte Lücke schließen
        affected = {h["package"] for h in hits.values()}
        ups = [dict(r) for r in c.execute("SELECT name, security, cves, held_back FROM updates WHERE host_id = ?",
                                          (host["id"],))]
        c.execute("UPDATE hosts SET update_count = ? WHERE id = ?",
                  (sum(1 for u in ups if update_counts(u) or u["name"] in affected), host["id"]))
        # Windows-, macOS- und Programm-Meldungen gibt es nur, solange ein Host sie braucht
        c.execute("DELETE FROM vuln_advisories WHERE bucket IN (?, ?, ?) AND id NOT IN "
                  "(SELECT advisory_id FROM vuln_hits)", (WINDOWS_BUCKET, MAC_BUCKET, "Veraltetes Programm"))
    return [dict(h, host_id=host["id"], hostname=host.get("hostname")) for k, h in hits.items() if k not in old]


def match_all(db: Database) -> list[dict]:
    new = []
    for h in db.list_hosts():
        new += match_host(db, h)
    return new


def notify_new(notifier, db: Database, new: list[dict]) -> None:
    by_host: dict = {}
    for h in new:
        by_host.setdefault((h["host_id"], h["hostname"]), set()).add(h["advisory_id"])
    for (host_id, hostname), ids in by_host.items():
        ids = sorted(ids)
        rows = db.query(f"SELECT id, cves, summary FROM vuln_advisories WHERE id IN ({','.join('?' * len(ids))})",
                        tuple(ids))
        lines = [f"{r['id']} {('(' + r['cves'].replace(',', ', ') + ')') if r['cves'] else ''} {r['summary'][:80]}"
                 for r in rows[:15]]
        notifier.emit("vulnerability", f"{hostname}: {len(ids)} neue bekannte Sicherheitslücke(n)",
                      "\n    ".join(lines) + ("\n    …" if len(rows) > 15 else ""),
                      {"id": host_id, "hostname": hostname})


def severity_rank(s: str) -> int:
    return SEVERITY_ORDER.get((s or "").lower(), 0)


def group_hits(rows: list[dict]) -> list[dict]:
    """Treffer eines Hosts je Meldung zusammenfassen (eine Meldung betrifft oft viele Pakete, z. B. alle
    linux-*-Pakete eines Kernels): schwerste und neueste zuerst."""
    groups: dict[str, dict] = {}
    for r in rows:
        g = groups.setdefault(r["advisory_id"], {
            "id": r["advisory_id"], "summary": r.get("summary") or "", "severity": r.get("severity") or "",
            "url": r.get("url") or "", "published": r.get("published") or "",
            "cves": [c.strip() for c in (r.get("cves") or "").split(",") if c.strip()], "packages": []})
        g["packages"].append({"name": r["package"], "installed": r.get("installed") or "", "fixed": r.get("fixed") or ""})
    out = list(groups.values())
    for g in out:
        g["packages"].sort(key=lambda p: p["name"])
        # gleiche Versionen für alle Pakete (typisch beim Kernel): einmal anzeigen statt je Paket
        versions = {(p["installed"], p["fixed"]) for p in g["packages"]}
        g["same_versions"] = versions.pop() if len(versions) == 1 else None
    out.sort(key=lambda g: g["published"], reverse=True)
    out.sort(key=lambda g: severity_rank(g["severity"]), reverse=True)
    return out


# --------------------------------------------------------------------------
# Lässt sich eine Lücke auf dem Host beheben? (nur anzeigen, was wirklich geht)
# --------------------------------------------------------------------------

_ABI = re.compile(r"(\d+\.\d+\.\d+-\d+)")          # Kernel-ABI im Paketnamen, z. B. linux-headers-6.8.0-142
_META = re.compile(r"^linux-(?:image-|headers-|modules-)?[a-z][a-z0-9]*(?:-[a-z][a-z0-9]*)*$")   # linux-generic …
FIX_ORDER = {"update": 0, "reboot": 1, "cleanup": 2, "none": 3}


def _abi_of(version: str) -> str:
    """'6.8.0-147.147' oder '6.8.0-147-generic' -> '6.8.0-147'."""
    m = _ABI.search(version or "")
    return m.group(1) if m else ""


def fix_states(db: Database, host: dict, groups: list[dict]) -> list[dict]:
    """Ergänzt je Meldung und Paket, was zu tun ist: update (Update in den Paketquellen behebt es), reboot (behobener
    Kernel installiert, läuft aber noch nicht), cleanup (neuerer Kernel läuft, altes Paket liegt nur noch herum) oder
    none (noch kein Update verfügbar – z. B. noch nicht veröffentlicht oder nur mit Ubuntu Pro). Nur Linux-Pakete;
    Windows/macOS-Meldungen gelten als behebbar (Updates/Programme)."""
    if (host.get("os_id") or "") in ("windows", "macos"):
        for g in groups:
            g["fix"] = "update"
        return groups
    flavor = (ecosystems_for(host) or ([], [], "deb"))[2]
    ups = {r["name"]: r["new_version"] for r in db.query("SELECT name, new_version FROM updates WHERE host_id = ?",
                                                          (host["id"],))}
    kernels = [r["version"] for r in db.query("SELECT version FROM packages WHERE host_id = ? AND name LIKE "
                                              "'linux-image-%'", (host["id"],)) if _ABI.search(r["version"] or "")]
    running = _abi_of(host.get("kernel") or "")

    def ge(a: str, b: str) -> bool:
        try:
            return versions.compare(a, b, flavor) >= 0
        except (ValueError, TypeError):
            return False

    def state(name: str, fixed: str) -> str:
        if name in ups and ge(ups[name], fixed):
            return "update"
        if _ABI.search(name) and _abi_of(fixed):          # Kernelpaket mit ABI im Namen bekommt nie ein Update
            if any(ge(k, fixed) for k in kernels):
                return "cleanup" if running and ge(running, _abi_of(fixed)) else "reboot"
            meta_fixed = fixed.replace("-", ".", 1)       # Metapakete: 6.8.0.147.147 statt 6.8.0-147.147
            base = _abi_of(fixed).split("-")[0] + "."     # nur Kernel-Metapakete derselben Linie (nicht linux-firmware)
            if any(_META.match(n) and v.startswith(base) and ge(v, meta_fixed) for n, v in ups.items()):
                return "update"
        return "none"
    for g in groups:
        for p in g["packages"]:
            p["fix"] = state(p["name"], p["fixed"]) if p["fixed"] else "none"
        g["fix"] = min((p["fix"] for p in g["packages"]), key=FIX_ORDER.get, default="none")
    return groups


def actionable_count(db: Database, host: dict) -> int:
    """Meldungen, gegen die man auf dem Host jetzt etwas tun kann (für Reiter und Übersichten)."""
    if not host.get("vuln_count"):
        return 0
    rows = db.query("SELECT v.* FROM vuln_hits v WHERE v.host_id = ?", (host["id"],))
    return sum(1 for g in fix_states(db, host, group_hits(rows)) if g["fix"] != "none")


def cleanup_packages(db: Database, host: dict, groups: list[dict]) -> list[str]:
    """Pakete alter Kernel, die gemeldete Lücken haben und gefahrlos weg können: alle installierten Pakete mit
    derselben Kernel-ABI (linux-image-…, -modules-, -headers-, -tools- …), nie die des laufenden Kernels.
    „apt autoremove“ reicht dafür nicht – apt behält den Vorgänger-Kernel absichtlich als Rückfallebene."""
    running = _abi_of(host.get("kernel") or "")
    abis = {_abi_of(p["name"]) for g in groups for p in g["packages"] if p.get("fix") == "cleanup"} - {"", running}
    if not abis or not running:
        return []
    names = [r["name"] for r in db.query("SELECT DISTINCT name FROM packages WHERE host_id = ? AND name LIKE 'linux-%'",
                                         (host["id"],))]
    return sorted(n for n in names if _abi_of(n) in abis and running not in n)
