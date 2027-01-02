"""Tägliches Aufräumen: alte Daten löschen und hängende Jobs beenden (läuft im Scheduler)."""

from __future__ import annotations

import json
import logging

from .db import Database, now

log = logging.getLogger("syschecker.cleanup")

DAY = 86400
# Tabelle -> (Zeitspalte, Aufbewahrung in Tagen, Zusatzbedingung)
RETENTION = {
    "jobs": ("created_at", 180, "status NOT IN ('pending', 'running', 'draft')"),
    "package_events": ("ts", 365, ""),
    "file_changes": ("ts", 365, ""),
    "inventory_events": ("ts", 365, ""),
    "audit_log": ("ts", 730, ""),
    "pending_hosts": ("last_seen", 30, ""),
    "login_ip_failures": ("first_at", 2, "COALESCE(locked_until, 0) < strftime('%s', 'now')"),
    "login_known_ips": ("last_ok", 180, ""),
    "update_guards": ("created_at", 365, "state IN ('ok', 'rolled_back', 'failed', 'cancelled')"),
    "rollouts": ("created_at", 365, "state IN ('done', 'cancelled')"),
    "vm_restores": ("started_at", 365, "status <> 'running'"),
    "client_pushes": ("created_at", 180, "status <> 'running'"),
    "backup_target_checks": ("ts", 365, ""),
    "backup_target_space": ("ts", 730, ""),
    "cis_history": ("scanned_at", 730, ""),
    "service_access_checks": ("created_at", 1, ""),
}
JOB_OUTPUT_DAYS = 30            # danach nur noch das Ende der Ausgabe behalten
STUCK_HOURS = 6                 # Obergrenze für Job-Arten ohne eigenes Zeitlimit
HEARTBEAT_STALE = 600           # Agent ab 0.11.19 meldet sich je laufendem Job; 10 min Stille = Job verloren
JOB_LIMITS = {                  # Zeitlimit je Art (Sekunden ab Start) – darüber gilt ein laufender Job als hängend
    "refresh": 1800, "verify": 3600, "reboot": 1800, "agent_update": 1800, "git_status": 1800, "git_clone": 3600,
    "git_keygen": 900, "git_roots_set": 900, "upgrade": 3 * 3600, "full_upgrade": 4 * 3600, "install": 2 * 3600,
    "remove": 2 * 3600, "autoremove": 2 * 3600, "service_access": 900,
}


def job_limit(job: dict) -> int:
    """Zeitlimit eines Jobs in Sekunden. Git-Update/Startskript: Zeitlimit des Startskripts plus 15 min."""
    params = job.get("params") or {}
    if job.get("type") in ("git_pull", "git_script"):
        return int(params.get("script_timeout") or 600) + 900
    return JOB_LIMITS.get(job.get("type") or "", STUCK_HOURS * 3600)


def reap_stuck_jobs(db: Database, at: int | None = None) -> int:
    """Jobs, die der Agent abgeholt, aber nicht zurückgemeldet hat (Absturz, Neustart, Verbindung weg): nach dem
    Zeitlimit der Job-Art bzw. 10 min ohne Lebenszeichen zu diesem Job als fehlgeschlagen beenden."""
    at = at or now()
    n = 0
    for job in db.query("SELECT id, type, params_json, started_at, heartbeat_at FROM jobs WHERE status = 'running'"):
        try:
            job["params"] = json.loads(job.pop("params_json") or "{}")
        except ValueError:
            job["params"] = {}
        limit = job_limit(job)
        if job["heartbeat_at"] and at - job["heartbeat_at"] > HEARTBEAT_STALE:
            why = (f"Seit {(at - job['heartbeat_at']) // 60} min kein Lebenszeichen des Agents zu diesem Job "
                   "(Host offline, Agent neu gestartet oder Verbindung unterbrochen)")
        elif job["started_at"] and at - job["started_at"] > limit:
            why = f"Zeitlimit überschritten ({limit // 60} min) – keine Rückmeldung des Agents"
        else:
            continue
        cur = db.execute("UPDATE jobs SET status = 'failed', finished_at = ?, output = COALESCE(output, '') || ? "
                         "WHERE id = ? AND status = 'running'", (at, f"\n[syschecker] {why}.", job["id"]))
        if cur.rowcount:
            n += 1
            try:
                from . import updateguard
                updateguard.on_job_result(db, job["id"])     # geprüftes Update: Funktionsprüfung entscheidet
            except Exception:  # noqa: BLE001
                log.exception("Geprüftes Update nach Zeitlimit von Job %s", job["id"])
    return n


def cleanup(db: Database, at: int | None = None) -> dict:
    at = at or now()
    result = {}
    for table, (col, days, extra) in RETENTION.items():
        try:
            cur = db.execute(f"DELETE FROM {table} WHERE {col} < ?" + (f" AND {extra}" if extra else ""),
                             (at - days * DAY,))
            result[table] = cur.rowcount
        except Exception as e:  # noqa: BLE001 – eine fehlende Spalte/Tabelle darf den Rest nicht verhindern
            log.warning("Aufräumen %s fehlgeschlagen: %s", table, e)
    db.execute("UPDATE jobs SET output = '[… gekürzt …]' || substr(output, -4000) "
               "WHERE finished_at < ? AND length(output) > 8000", (at - JOB_OUTPUT_DAYS * DAY,))
    result["stuck_jobs"] = reap_stuck_jobs(db, at)
    from .forecast import prune as prune_disks
    result["disk_samples"] = prune_disks(db, at)
    from .trends import prune as prune_trends
    result["metric_samples"] = prune_trends(db, at)
    from .tasks import prune as prune_tasks
    result["tasks"] = prune_tasks(db)
    from .oncall import prune as prune_alerts
    result["alerts"] = prune_alerts(db, at)
    from .seclog import cleanup as prune_seclog
    result["host_seclog"] = prune_seclog(db)
    from .runlock import prune as prune_locks
    result["run_locks"] = prune_locks(db)
    return result


def scheduled_task(db: Database):
    state = {"last": 0}

    def cleanup_if_due(now_ts: float) -> None:
        if now_ts - state["last"] >= 60:                # hängende Jobs jede Minute, Aufräumen täglich
            state["last"] = now_ts
            reap_stuck_jobs(db, int(now_ts))
            if int(db.get_setting("cleanup_last") or 0) < now_ts - DAY:
                db.set_setting("cleanup_last", str(int(now_ts)))
                log.info("Aufräumen: %s", cleanup(db, int(now_ts)))
    return cleanup_if_due
