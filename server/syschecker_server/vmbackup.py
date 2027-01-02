"""Warnung „VM ohne aktuelles Backup“ – aus den Backup-Listen der Proxmox-Umgebungen.

Funktioniert auch für fremde VMs ohne Agent: gebraucht wird nur die Proxmox-API (die Liste wird ohnehin alle
30 Minuten gelesen). Ausgenommen sind Vorlagen, VMs mit dem Proxmox-Tag ``no-backup`` und Namen nach Muster
(Verwaltung → Grenzwerte). Benachrichtigt wird beim Auftreten und bei Verschlimmerung (Warnung → kritisch).
"""

from __future__ import annotations

import fnmatch
import json
import logging
import time

from . import health
from .db import Database, now
from .plural import count as pl_count

log = logging.getLogger("syschecker.vmbackup")
SKIP_TAGS = ("no-backup", "nobackup", "kein-backup", "syschecker-restoretest")   # letzteres: Test-VMs
DAY = 86400
notifier = None                    # wird in main.py gesetzt


def _patterns(text: str) -> list[str]:
    return [p.strip() for p in (text or "").replace("\n", ",").split(",") if p.strip()]


def evaluate(db: Database, cfg: dict | None = None, at: float | None = None) -> list[dict]:
    """Alle VMs mit zu altem (oder fehlendem) Backup."""
    cfg = cfg or health.config(db)
    at = at or time.time()
    warn, crit = cfg.get("vm_backup_days") or 0, cfg.get("vm_backup_crit") or 0
    if not warn:
        return []
    ignore = _patterns(cfg.get("vm_backup_ignore", ""))
    # Sicherungen, die nur am externen Ziel liegen (Restic …), zählen – Dateien in der Zwischenablage davor nicht
    from .backuptargets import external_times, staging_only
    skip = staging_only(db)
    ext_runs, ext_stored = external_times(db)
    out = []
    for vm in db.query("SELECT v.cluster_id, v.vmid, v.name, v.node, v.status, v.tags, v.backups_json, v.host_id, "
                       "v.details_at, c.name AS cluster FROM proxmox_vms v JOIN proxmox_clusters c "
                       "ON c.id = v.cluster_id WHERE v.template = 0"):
        tags = {t.strip().lower() for t in (vm["tags"] or "").replace(",", ";").split(";")}
        if tags & set(SKIP_TAGS) or any(fnmatch.fnmatch(vm["name"] or "", p) for p in ignore):
            continue
        if not vm["details_at"]:               # Backup-Liste noch nie gelesen – keine Aussage
            continue
        if cfg.get("vm_backup_running_only") and vm["status"] != "running":
            continue
        backups = json.loads(vm["backups_json"] or "[]")
        last = max([b.get("time") or 0 for b in backups if b.get("storage") not in skip] + [ext_runs.get((vm["cluster_id"], vm["vmid"]), 0),
                                                            ext_stored.get(vm["vmid"], 0)])
        age = (at - last) / DAY if last else None
        if age is not None and age < warn:
            continue
        severity = "critical" if age is None or (crit and age >= crit) else "warning"
        name = vm["name"] or f"VM {vm['vmid']}"
        msg = (f"{name} ({vm['cluster']}): noch nie gesichert" if age is None else
               f"{name} ({vm['cluster']}): letztes Backup vor {pl_count(format(age, '.0f'), 'Tag|Tagen')}")
        out.append({"cluster_id": vm["cluster_id"], "vmid": vm["vmid"], "name": name, "cluster": vm["cluster"],
                    "node": vm["node"], "host_id": vm["host_id"], "status": vm["status"], "last": last or None,
                    "age_days": age, "severity": severity, "message": msg})
    out.sort(key=lambda r: (r["severity"] != "critical", -(r["age_days"] or 1e9)))
    return out


def update(db: Database, at: float | None = None) -> list[dict]:
    """Zustand abgleichen und neue/verschlimmerte Fälle melden."""
    issues = evaluate(db, at=at)
    old = {(r["cluster_id"], r["vmid"]): r for r in db.query("SELECT * FROM vm_backup_alerts")}
    current = set()
    for i in issues:
        key = (i["cluster_id"], i["vmid"])
        current.add(key)
        prev = old.get(key)
        rank = health.RANK[i["severity"]]
        if prev is None:
            db.execute("INSERT INTO vm_backup_alerts(cluster_id, vmid, severity, message, since, notified) "
                       "VALUES(?, ?, ?, ?, ?, ?)", (i["cluster_id"], i["vmid"], i["severity"], i["message"], now(),
                                                   rank))
            _notify(db, i)
        else:
            db.execute("UPDATE vm_backup_alerts SET severity = ?, message = ?, notified = MAX(notified, ?) "
                       "WHERE cluster_id = ? AND vmid = ?", (i["severity"], i["message"], rank, *key))
            if rank > (prev["notified"] or 0):
                _notify(db, i)
    for key, prev in old.items():
        if key not in current:
            db.execute("DELETE FROM vm_backup_alerts WHERE cluster_id = ? AND vmid = ?", key)
            exists = db.one("SELECT 1 FROM proxmox_vms WHERE cluster_id = ? AND vmid = ?", key)
            if notifier and exists and not _quiet(db, key):
                notifier.emit("health_recovered", f"Backup wieder aktuell: {prev['message'].split(':')[0]}", "", vm=key)
    return issues


def _quiet(db: Database, key) -> bool:
    """Gehört die VM zu einem Host im Wartungsmodus, wird nichts gemeldet."""
    from .maintenance import active
    row = db.one("SELECT h.maintenance_until FROM proxmox_vms v JOIN hosts h ON h.id = v.host_id "
                 "WHERE v.cluster_id = ? AND v.vmid = ?", key)
    return bool(row and active(row))


def _notify(db: Database, issue: dict) -> None:
    if not notifier or _quiet(db, (issue["cluster_id"], issue["vmid"])):
        return
    notifier.emit("vm_backup", issue["message"], f"/vms/{issue['cluster_id']}/{issue['vmid']}",
                  {"id": issue["host_id"], "hostname": issue["name"]} if issue.get("host_id") else None,
                  vm=(issue["cluster_id"], issue["vmid"]))


def scheduled_task(db: Database):
    state = {"last": 0.0}

    def tick(now_ts: float) -> None:
        if now_ts - state["last"] < 600:
            return
        state["last"] = now_ts
        try:
            update(db, now_ts)
        except Exception:  # noqa: BLE001
            log.exception("Backup-Prüfung der VMs")
    return tick
