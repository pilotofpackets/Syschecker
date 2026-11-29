"""Betriebszustand der Hosts: Speicherplatz, fehlgeschlagene Dienste, TLS-Zertifikate, Last und RAM.

Bei jedem Report bewertet der Server die Werte des Agents gegen die Grenzwerte (Verwaltung → Grenzwerte) und
merkt sich die aktiven Probleme in ``host_health``. Benachrichtigt wird beim Auftreten und wenn ein Problem
schlimmer wird (Warnung → kritisch); Last und RAM erst, wenn der Zustand eine Weile anhält. Einzelne Probleme
lassen sich pro Host ignorieren (z. B. ein bekannter, harmloser fehlgeschlagener Dienst).
"""

from __future__ import annotations

import fnmatch
import json
import time

from .db import Database, now
from .plural import count as pl_count

DEFAULTS = {"disk_warn": 85, "disk_crit": 95, "disk_warn_free_gb": 30, "disk_crit_free_gb": 10, "inode_warn": 85, "inode_crit": 95, "cert_warn": 21, "cert_crit": 7,
            "mem_warn": 90, "load_warn": 0.0, "sustain": 15, "units": True,
            "ignore_units": "", "ignore_mounts": "/snap/*, /boot/efi", "patch_days": 7, "eol_days": 180,
            "forecast_warn": 14, "forecast_crit": 3, "vm_backup_days": 2, "vm_backup_crit": 7,
            "vm_backup_ignore": "", "vm_backup_running_only": False}
KINDS = {"disk": "Speicherplatz", "unit": "Dienst", "cert": "Zertifikat", "resource": "Last/RAM",
         "patch": "Sicherheitsupdates offen", "eol": "Betriebssystem-Ende", "mobile": "iPhone/iPad"}
EVENT = {"disk": "disk_full", "unit": "unit_failed", "cert": "cert_expiring", "resource": "resources",
         "patch": "security_overdue", "eol": "os_eol", "mobile": "mobile_issue"}
SUSTAINED = ("resource",)
RANK = {"warning": 1, "critical": 2}


# --------------------------------------------------------------------------
# Grenzwerte
# --------------------------------------------------------------------------

def config(db: Database) -> dict:
    cfg = dict(DEFAULTS)
    try:
        cfg.update(json.loads(db.get_setting("health") or "{}"))
    except ValueError:
        pass
    return cfg


def save_config(db: Database, form: dict) -> dict:
    def num(key, low, high, cast=int):
        raw = str(form.get(key, "")).strip().replace(",", ".")
        try:
            return max(low, min(high, cast(raw))) if raw else DEFAULTS[key]
        except ValueError:
            raise ValueError(f"Ungültiger Wert für {key}: {raw}")
    cfg = {"disk_warn": num("disk_warn", 1, 100), "disk_crit": num("disk_crit", 1, 100),
           "inode_warn": num("inode_warn", 1, 100), "inode_crit": num("inode_crit", 1, 100),
           "cert_warn": num("cert_warn", 0, 365), "cert_crit": num("cert_crit", 0, 365),
           "mem_warn": num("mem_warn", 0, 100), "load_warn": num("load_warn", 0, 100, float),
           "sustain": num("sustain", 0, 1440), "units": bool(form.get("units")),
           "disk_warn_free_gb": num("disk_warn_free_gb", 0, 100000),
           "disk_crit_free_gb": num("disk_crit_free_gb", 0, 100000),
           "patch_days": num("patch_days", 0, 365), "eol_days": num("eol_days", 0, 1095),
           "forecast_warn": num("forecast_warn", 0, 365), "forecast_crit": num("forecast_crit", 0, 365),
           "vm_backup_days": num("vm_backup_days", 0, 365), "vm_backup_crit": num("vm_backup_crit", 0, 365),
           "vm_backup_ignore": str(form.get("vm_backup_ignore") or "").strip()[:1000],
           "vm_backup_running_only": bool(form.get("vm_backup_running_only")),
           "ignore_units": str(form.get("ignore_units") or "").strip()[:1000],
           "ignore_mounts": str(form.get("ignore_mounts") or "").strip()[:1000]}
    for a, b in (("disk_warn", "disk_crit"), ("inode_warn", "inode_crit")):
        if cfg[a] > cfg[b]:
            raise ValueError("Die Warnschwelle darf nicht über der kritischen Schwelle liegen")
    if cfg["cert_crit"] > cfg["cert_warn"]:
        raise ValueError("Zertifikate: „kritisch“ muss weniger Tage haben als „Warnung“")
    db.set_setting("health", json.dumps(cfg))
    return cfg


def _patterns(text: str) -> list[str]:
    return [p.strip() for p in (text or "").replace("\n", ",").split(",") if p.strip()]


# --------------------------------------------------------------------------
# Bewertung
# --------------------------------------------------------------------------

def _gib(n: float) -> str:
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if abs(n) < 1024 or unit == "TB":
            return f"{n:.0f} {unit}" if unit in ("B", "KB") else f"{n:.1f} {unit}"
        n /= 1024
    return str(n)


def mount_label(mount: str) -> str:
    """Lesbarer Name eines Datenträgers für Meldungen: „/“ ist die Systemplatte, „C:“ das Laufwerk C:."""
    m = str(mount or "")
    if m == "/":
        return "Systemplatte (/)"
    if len(m) <= 3 and m[:1].isalpha() and m[1:2] == ":":
        return f"Laufwerk {m[:2].upper()}"
    return m


def days_left(not_after: float, at: float | None = None) -> float:
    return (not_after - (at or time.time())) / 86400


def evaluate(facts: dict, cfg: dict, at: float | None = None) -> list[dict]:
    """Aktuelle Probleme aus den Fakten eines Reports: [{key, kind, severity, message}]."""
    at = at or time.time()
    out = []
    mounts = _patterns(cfg["ignore_mounts"])
    for d in facts.get("disks") or []:
        if not isinstance(d, dict) or any(fnmatch.fnmatch(str(d.get("mount")), p) for p in mounts):
            continue
        used, free = d.get("used") or 0, d.get("free") or 0
        if used + free > 0:
            pct = 100 * used / (used + free)          # wie df: reservierte Blöcke zählen nicht als frei
            # Prozent allein täuscht bei großen Platten (93 % von 2 TB = 140 GB frei): zählt nur, wenn auch wirklich
            # wenig frei ist (… GB frei, 0 = nur Prozent)
            gb = 1024 ** 3

            def tight(key):
                limit = cfg.get(key, DEFAULTS[key]) or 0
                return not limit or free < limit * gb
            sev = "critical" if pct >= cfg["disk_crit"] and tight("disk_crit_free_gb") else \
                "warning" if pct >= cfg["disk_warn"] and tight("disk_warn_free_gb") else None
            if sev:
                msg = f"{mount_label(d['mount'])} zu {pct:.0f} % voll (noch {_gib(free)} frei)"
                if d.get("purgeable"):
                    msg += f" – dazu {_gib(d['purgeable'])} löschbar (iCloud, Caches, Snapshots; gibt macOS bei Bedarf frei)"
                out.append({"key": f"disk:{d['mount']}", "kind": "disk", "severity": sev, "message": msg})
        total, ifree = d.get("inodes_total") or 0, d.get("inodes_free")
        if total and ifree is not None:
            pct = 100 * (total - ifree) / total
            sev = "critical" if pct >= cfg["inode_crit"] else "warning" if pct >= cfg["inode_warn"] else None
            if sev:
                out.append({"key": f"inode:{d['mount']}", "kind": "disk", "severity": sev,
                            "message": f"{mount_label(d['mount'])}: {pct:.0f} % der Inodes belegt (viele kleine Dateien)"})
    if cfg["units"]:
        ignore = _patterns(cfg["ignore_units"])
        if ((facts.get("hardware") or {}).get("virtualization") or "none") != "none":
            # VMs haben keine Firmware zum Aktualisieren – fwupd-refresh schlägt dort regelmäßig fehl
            ignore.append("fwupd-refresh.service")
        for unit in facts.get("failed_units") or []:
            unit = str(unit)
            if not any(fnmatch.fnmatch(unit, p) for p in ignore):
                out.append({"key": f"unit:{unit}", "kind": "unit", "severity": "critical",
                            "message": f"Dienst {unit} ist fehlgeschlagen"})
    certs: dict = {}                          # gleiches Zertifikat in Datei und an Port = ein Problem
    for c in facts.get("certs") or []:
        if isinstance(c, dict) and c.get("not_after"):
            certs.setdefault(c.get("serial") or c.get("source"), []).append(c)
    for ident, group in certs.items():
        c = group[0]
        left = days_left(c["not_after"], at)
        sev = "critical" if left <= cfg["cert_crit"] else "warning" if left <= cfg["cert_warn"] else None
        if not sev:
            continue
        name = c.get("subject") or ", ".join((c.get("names") or [])[:2]) or "?"
        when = time.strftime("%d.%m.%Y", time.localtime(c["not_after"]))
        msg = (f"Zertifikat {name} ist seit {pl_count(int(-left) + 1, 'Tag|Tagen')} abgelaufen" if left < 0 else
               f"Zertifikat {name} läuft in {pl_count(int(left), 'Tag|Tagen')} ab ({when})")
        out.append({"key": f"cert:{ident}", "kind": "cert", "severity": sev,
                    "message": f"{msg} – {', '.join(str(g.get('source')) for g in group)}"})
    res = facts.get("resources") or {}
    if cfg["mem_warn"] and res.get("mem_total_kb") and res.get("mem_available_kb") is not None:
        pct = 100 * (1 - res["mem_available_kb"] / res["mem_total_kb"])
        if pct >= cfg["mem_warn"]:
            out.append({"key": "mem", "kind": "resource", "severity": "warning",
                        "message": f"Arbeitsspeicher zu {pct:.0f} % belegt "
                                   f"(noch {_gib(res['mem_available_kb'] * 1024)} verfügbar)"})
    load = res.get("load") or []
    if cfg["load_warn"] and len(load) >= 2 and res.get("cores"):
        per_core = load[1] / res["cores"]
        if per_core >= cfg["load_warn"]:
            out.append({"key": "load", "kind": "resource", "severity": "warning",
                        "message": f"Hohe Last: {load[1]:.1f} (5 min) bei {res['cores']} Kernen"})
    return out


def host_level_issues(db: Database, host_id: str, cfg: dict, at: float | None = None) -> list[dict]:
    """Probleme aus den gespeicherten Daten (nicht aus den Fakten): offene Sicherheitsupdates, OS-Support-Ende."""
    at = at or time.time()
    out = []
    if cfg.get("patch_days"):
        row = db.one("SELECT MIN(first_seen) AS oldest, COUNT(*) AS n FROM updates WHERE host_id = ? AND security = 1",
                     (host_id,))
        if row and row["oldest"]:
            age = int((at - row["oldest"]) // 86400)
            if age >= cfg["patch_days"]:
                out.append({"key": "patch", "kind": "patch",
                            "severity": "critical" if age >= 2 * cfg["patch_days"] else "warning",
                            "message": f"{pl_count(row['n'], 'Sicherheitsupdate|Sicherheitsupdates')} offen, ältestes seit {age} Tagen"})
    if cfg.get("forecast_warn"):
        from . import forecast
        mounts = _patterns(cfg["ignore_mounts"])
        for mount, f in forecast.for_host(db, host_id, at).items():
            if f.get("days") is None or any(fnmatch.fnmatch(mount, p) for p in mounts):
                continue
            days = f["days"]
            if days <= cfg["forecast_warn"]:
                lo, hi = round(f.get("low") or 0), round(f.get("high") or 0)
                span = f" (zwischen {lo} und {hi})" if f.get("low") and f.get("high") and lo != hi else ""
                when = "in weniger als einem Tag" if days < 1 else f"in etwa {pl_count(format(days, '.0f'), 'Tag|Tagen')}"
                out.append({"key": f"forecast:{mount}", "kind": "disk",
                            "severity": "critical" if days <= cfg["forecast_crit"] else "warning",
                            "message": f"{mount_label(mount)} ist bei gleichem Wachstum {when} voll{span}"})
    if cfg.get("eol_days"):
        from . import eol
        h = db.one("SELECT os_id, os_version, os_pretty FROM hosts WHERE id = ?", (host_id,))
        found = eol.eol_for(db, h["os_id"], h["os_version"], h["os_pretty"] or "") if h and h["os_id"] else None
        if found:
            left = eol.days_left(found[0])
            name = h["os_pretty"] or f"{h['os_id']} {h['os_version']}"
            when = time.strftime("%d.%m.%Y", time.strptime(found[0], "%Y-%m-%d"))
            if left < 0:
                out.append({"key": "eol", "kind": "eol", "severity": "critical",
                            "message": f"{name}: keine Sicherheitsupdates mehr seit {when}"})
            elif left <= cfg["eol_days"]:
                out.append({"key": "eol", "kind": "eol", "severity": "warning",
                            "message": f"{name}: Sicherheitsupdates enden am {when} (in {left} Tagen)"})
    from . import mobile                     # iPhone/iPad: iOS veraltet, Code-Sperre, meldet sich nicht
    out += mobile.issues(db, host_id, at)
    return out


def update(db: Database, host: dict, facts: dict, notifier=None, at: float | None = None) -> list[dict]:
    """Probleme eines Hosts abgleichen, Benachrichtigungen auslösen; gibt die aktiven Probleme zurück."""
    cfg = config(db)
    ts = int(at or now())
    current = {i["key"]: i for i in evaluate(facts, cfg, at) + host_level_issues(db, host["id"], cfg, at)}
    ignored = {r["key"] for r in db.query("SELECT key FROM health_ignores WHERE host_id = ?", (host["id"],))}
    old = {r["key"]: r for r in db.query("SELECT * FROM host_health WHERE host_id = ?", (host["id"],))}
    name = host.get("hostname") or host["id"]
    from .maintenance import active_id
    quiet = active_id(db, host["id"], at)   # Wartungsmodus: nichts melden, nichts als gemeldet markieren (kommt danach)
    for key, row in old.items():
        if key not in current:
            db.execute("DELETE FROM host_health WHERE host_id = ? AND key = ?", (host["id"], key))
            if row["notified"] and notifier and key not in ignored and not quiet:
                notifier.emit("health_recovered", f"{name}: behoben – {row['message']}", "", host)
    for key, issue in current.items():
        row = old.get(key)
        since = row["since"] if row else ts
        notified = row["notified"] if row else 0
        due = issue["kind"] not in SUSTAINED or ts - since >= cfg["sustain"] * 60
        if key not in ignored and due and RANK[issue["severity"]] > notified and not quiet:
            if notifier:
                notifier.emit(EVENT[issue["kind"]], f"{name}: {issue['message']}",
                              "kritisch" if issue["severity"] == "critical" else "Warnung", host)
            notified = RANK[issue["severity"]]
        # Wird es nur wieder etwas besser (kritisch -> Warnung), bleibt der Meldestand: eine Platte, die um 95 %
        # pendelt, meldet sich so nicht bei jedem Überschreiten neu. Erst wenn das Problem ganz weg war, zählt es neu.
        db.execute("INSERT INTO host_health(host_id, key, kind, severity, message, since, notified, updated_at) "
                   "VALUES(?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT(host_id, key) DO UPDATE SET "
                   "severity = excluded.severity, message = excluded.message, notified = excluded.notified, "
                   "updated_at = excluded.updated_at",
                   (host["id"], key, issue["kind"], issue["severity"], issue["message"], since, notified, ts))
    recount(db, host["id"])
    return list(current.values())


def recount(db: Database, host_id: str) -> None:
    row = db.one("SELECT SUM(severity = 'critical') AS crit, SUM(severity = 'warning') AS warn FROM host_health h "
                 "WHERE host_id = ? AND NOT EXISTS (SELECT 1 FROM health_ignores i WHERE i.host_id = h.host_id "
                 "AND i.key = h.key)", (host_id,))
    db.execute("UPDATE hosts SET health_crit = ?, health_warn = ? WHERE id = ?",
               (row["crit"] or 0, row["warn"] or 0, host_id))


def reevaluate_all(db: Database) -> None:
    """Nach geänderten Grenzwerten: alle Hosts mit ihren letzten Fakten neu bewerten (ohne Benachrichtigung)."""
    for h in db.query("SELECT id, hostname, facts_json FROM hosts WHERE last_report IS NOT NULL"):
        facts = json.loads(h["facts_json"] or "{}")
        try:
            update(db, {"id": h["id"], "hostname": h["hostname"]}, facts)
        except (TypeError, KeyError, ValueError, AttributeError):    # alte, ungeprüft gespeicherte Fakten
            continue


# --------------------------------------------------------------------------
# Abfragen
# --------------------------------------------------------------------------

def host_issues(db: Database, host_id: str, include_ignored: bool = False) -> list[dict]:
    rows = db.query("SELECT h.*, i.created_by AS ignored_by FROM host_health h LEFT JOIN health_ignores i "
                    "ON i.host_id = h.host_id AND i.key = h.key WHERE h.host_id = ? "
                    "ORDER BY h.severity = 'critical' DESC, h.kind, h.key", (host_id,))
    return [dict(r, ignored=r["ignored_by"] is not None) for r in rows if include_ignored or r["ignored_by"] is None]


def fleet_issues(db: Database) -> list[dict]:
    return db.query("SELECT h.*, o.hostname FROM host_health h JOIN hosts o ON o.id = h.host_id "
                    "WHERE NOT EXISTS (SELECT 1 FROM health_ignores i WHERE i.host_id = h.host_id AND i.key = h.key) "
                    "ORDER BY h.severity = 'critical' DESC, h.since, o.hostname COLLATE NOCASE")


def fleet_certs(db: Database) -> list[dict]:
    out = []
    for h in db.query("SELECT id, hostname, facts_json FROM hosts"):
        for c in (json.loads(h["facts_json"] or "{}").get("certs") or []):
            if isinstance(c, dict) and isinstance(c.get("not_after"), (int, float)) and 0 < c["not_after"] < 2 ** 34:
                out.append(dict(c, host_id=h["id"], hostname=h["hostname"], days=days_left(c["not_after"])))
    return sorted(out, key=lambda c: c["not_after"])


def set_ignored(db: Database, host_id: str, key: str, ignored: bool, user: str) -> None:
    if ignored:
        db.execute("INSERT OR IGNORE INTO health_ignores(host_id, key, created_by, created_at) VALUES(?, ?, ?, ?)",
                   (host_id, key, user, now()))
    else:
        db.execute("DELETE FROM health_ignores WHERE host_id = ? AND key = ?", (host_id, key))
    recount(db, host_id)
