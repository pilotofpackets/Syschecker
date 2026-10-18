"""Tägliches Aufräumen: alte Daten löschen und hängende Jobs beenden (läuft im Scheduler)."""

from __future__ import annotations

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
}
JOB_OUTPUT_DAYS = 30            # danach nur noch das Ende der Ausgabe behalten
STUCK_HOURS = 6                 # „läuft“ ohne Rückmeldung -> fehlgeschlagen


def reap_stuck_jobs(db: Database, at: int | None = None) -> int:
    """Jobs, die der Agent abgeholt, aber nie zurückgemeldet hat (Absturz, Neustart, Verbindung weg)."""
    at = at or now()
    cur = db.execute("UPDATE jobs SET status = 'failed', finished_at = ?, output = COALESCE(output, '') || ? "
                     "WHERE status = 'running' AND started_at < ?",
                     (at, f"\n[syschecker] Keine Rückmeldung des Agents nach {STUCK_HOURS} h – als fehlgeschlagen "
                          "markiert (Agent abgestürzt, Host neu gestartet oder Verbindung unterbrochen).",
                      at - STUCK_HOURS * 3600))
    return cur.rowcount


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
    from .seclog import cleanup as prune_seclog
    result["host_seclog"] = prune_seclog(db)
    return result


def scheduled_task(db: Database):
    state = {"last": 0}

    def cleanup_if_due(now_ts: float) -> None:
        if now_ts - state["last"] >= 3600:              # hängende Jobs stündlich, Aufräumen täglich
            state["last"] = now_ts
            reap_stuck_jobs(db, int(now_ts))
            if int(db.get_setting("cleanup_last") or 0) < now_ts - DAY:
                db.set_setting("cleanup_last", str(int(now_ts)))
                log.info("Aufräumen: %s", cleanup(db, int(now_ts)))
    return cleanup_if_due
