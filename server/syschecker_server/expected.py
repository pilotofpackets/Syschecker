"""Erwartete Ausfälle: Was syschecker selbst auslöst, ist kein Alarm.

Ein Neustart-Job (geplant oder von Hand), ein Update, ein Agent-Update, „VM neu starten“, Wiederherstellen oder
Umzug machen eine Maschine kurz unerreichbar oder starten Container neu. Dafür gibt es keine Meldung „offline“,
„antwortet nicht mehr auf Ping“ oder „Container … gestoppt“ – solange die Maschine im erwarteten Zeitfenster
wiederkommt. Bleibt sie länger weg, kommt die Meldung wie sonst (dann stimmt wirklich etwas nicht).
Schlägt die Aufgabe selbst fehl, meldet syschecker das weiterhin („Job fehlgeschlagen“).

Zeitfenster:
- Job läuft auf der Maschine: die ganze Zeit.
- Neustart-Job: bis zur geplanten Neustartzeit (Verzögerung) plus REBOOT_WINDOW.
- andere Jobs (Updates, Agent-Update, Git, Pakete …): AFTER_JOB nach dem Ende.
- Server-Aufgabe an der VM (Neustart, Herunterfahren, Snapshot, Wiederherstellen, Umzug …): solange sie läuft
  und AFTER_TASK danach.
- VM von syschecker heruntergefahren oder ausgeschaltet: solange sie laut Proxmox nicht läuft.
"""

from __future__ import annotations

import json
import time

from .db import JOB_TYPES, Database

REBOOT_WINDOW = 900        # Neustart: so lange darf es dauern, bis der Agent sich wieder meldet
AFTER_JOB = 600            # nach anderen Jobs (Dienste, Netz oder Agent wurden neu gestartet)
AFTER_TASK = 900           # nach Server-Aufgaben an der VM
_JOB_LOOKBACK = 1440 * 60 + REBOOT_WINDOW   # längste Neustart-Verzögerung (24 h) plus Fenster
_STOPPED_BY_US = (": herunterfahren", ": hart ausschalten")     # Titel aus vms.ACTIONS


def _job_label(jtype: str) -> str:
    return JOB_TYPES.get(jtype, jtype)


def host_reason(db: Database, host_id: str, now: float | None = None) -> str:
    """Warum ein Ausfall dieser Maschine gerade erwartet ist – leer, wenn nicht."""
    now = now or time.time()
    for j in db.query("SELECT id, type, params_json, status, finished_at, output FROM jobs WHERE host_id = ? AND "
                      "(status = 'running' OR finished_at >= ?) ORDER BY id DESC LIMIT 20",
                      (host_id, int(now - _JOB_LOOKBACK))):
        label = _job_label(j["type"])
        if j["status"] == "running":
            return f"Job #{j['id']} ({label}) läuft"
        if not j["finished_at"]:
            continue
        until = j["finished_at"] + AFTER_JOB
        if j["type"] == "reboot" and j["status"] == "success" and "Kein Neustart nötig" not in (j["output"] or ""):
            try:
                delay = int((json.loads(j["params_json"] or "{}") or {}).get("delay_minutes") or 0)
            except (ValueError, TypeError):
                delay = 0
            until = j["finished_at"] + max(0, min(delay, 1440)) * 60 + REBOOT_WINDOW
        if now < until:
            return f"geplanter Vorgang: Job #{j['id']} ({label})"
    for vm in db.query("SELECT cluster_id, vmid FROM proxmox_vms WHERE host_id = ?", (host_id,)):
        reason = vm_reason(db, vm["cluster_id"], vm["vmid"], now)
        if reason:
            return reason
    return ""


def vm_reason(db: Database, cluster_id: int, vmid: int, now: float | None = None) -> str:
    """Warum ein Ausfall dieser VM gerade erwartet ist (Server-Aufgabe von syschecker) – leer, wenn nicht."""
    now = now or time.time()
    url = f"/vms/{int(cluster_id)}/{int(vmid)}"
    rows = db.query("SELECT id, kind, title, status, finished_at FROM tasks WHERE (target_url = ? OR target_url "
                    "LIKE ?) ORDER BY id DESC LIMIT 5", (url, url + "#%"))
    for t in rows:
        if t["status"] == "running":
            return f"Aufgabe #{t['id']} läuft: {t['title']}"
        if t["finished_at"] and now - t["finished_at"] < AFTER_TASK:
            return f"geplanter Vorgang: Aufgabe #{t['id']} ({t['title']})"
    last_action = next((t for t in rows if t["kind"] == "vm_action"), None)
    if last_action and last_action["status"] == "success" and \
            any(last_action["title"].endswith(s) for s in _STOPPED_BY_US):
        vm = db.one("SELECT status FROM proxmox_vms WHERE cluster_id = ? AND vmid = ?", (cluster_id, vmid))
        if vm and vm["status"] != "running":
            return f"von syschecker ausgeschaltet ({last_action['title']})"
    return ""
