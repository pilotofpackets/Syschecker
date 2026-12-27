"""VMs, die plötzlich nicht mehr laufen: erkennen, einordnen, melden.

Proxmox meldet jede Minute den Status aller VMs. Lief eine VM eben noch und ist jetzt aus, fragt syschecker nach dem
Grund – erst beim nächsten Abgleich (ein Neustart ist dann vorbei):

- syschecker hat sie selbst ausgeschaltet, oder eine Aufgabe an der VM läuft noch: kein Alarm.
- In Proxmox steht eine Aufgabe zum Herunterfahren oder Stoppen: kein Alarm, aber an der VM steht, wer es war.
- Sonst hat sich das Gastsystem selbst ausgeschaltet, oder der VM-Prozess wurde beendet (z. B. weil dem Node der
  Arbeitsspeicher ausging): Meldung „VM läuft unerwartet nicht mehr“ samt den Aufgaben, die syschecker gerade ausführte.

Maschinen mit Agent meldet schon „Host meldet sich nicht mehr“ – bei ihnen steht der Grund nur an der VM.
"""

from __future__ import annotations

from urllib.parse import quote

from . import expected, proxmox
from .db import Database

STOP_TASKS = {"qmshutdown", "qmstop", "qmsuspend", "vzshutdown", "vzstop", "vzsuspend", "hastop", "stopall"}
START_TASKS = {"qmstart", "qmreboot", "qmresume", "vzstart", "vzreboot", "vzresume", "hastart", "startall"}
PLAN_TASKS = ("vm_backup_plan", "vm_snapshot_plan", "vm_restore_test", "vm_backup_now", "vm_snapshot")
LOOKBACK = 3600                        # so weit zurück zählt eine Stopp-Aufgabe in Proxmox
AROUND = 300                           # so kurz vorher beendete syschecker-Aufgaben stehen mit in der Meldung
notifier = None                        # wird in main.py gesetzt


def _stopped_in_proxmox(client, vm: dict, since: int) -> str:
    """Wer die VM in Proxmox ausgeschaltet hat – leer, wenn es dort keine Aufgabe dazu gibt."""
    try:
        rows = client.request("GET", f"/nodes/{quote(vm['node'])}/tasks?vmid={int(vm['vmid'])}&source=all&limit=50"
                                     f"&since={int(since)}") or []
    except proxmox.ProxmoxError:
        return ""
    rows = [r for r in rows if isinstance(r, dict) and r.get("type") in STOP_TASKS | START_TASKS]
    last = max(rows, key=lambda r: int(r.get("starttime") or 0), default=None)
    return f"in Proxmox ausgeschaltet von {last.get('user') or '?'}" if last and last["type"] in STOP_TASKS else ""


def _meanwhile(db: Database, at: int) -> str:
    """Was syschecker auf Proxmox gerade tat, als die VM ausging – für die Ursachensuche."""
    rows = db.query(f"SELECT id, title FROM tasks WHERE kind IN ({', '.join('?' * len(PLAN_TASKS))}) AND started_at <= ? "
                    "AND (finished_at IS NULL OR finished_at >= ?) ORDER BY id", (*PLAN_TASKS, at, at - AROUND))
    return ", ".join(f"{r['title']} (Aufgabe #{r['id']})" for r in rows)


def check(db: Database, cluster: dict, client, known: dict, at: int) -> None:
    """Nach jedem Abgleich: ``known`` ist der Stand davor ({vmid: Zeile})."""
    for vm in db.query("SELECT * FROM proxmox_vms WHERE cluster_id = ? AND template = 0", (cluster["id"],)):
        old = known.get(vm["vmid"])
        key = (cluster["id"], vm["vmid"])
        name = f"VM {vm['vmid']} {vm['name']}".strip()
        if vm["status"] == "running":
            if vm["down_since"]:
                db.execute("UPDATE proxmox_vms SET down_since = NULL, down_alert = 0, down_note = '' "
                           "WHERE cluster_id = ? AND vmid = ?", key)
                if vm["down_alert"] and not vm["host_id"] and notifier:
                    notifier.emit("vm_running", f"{name} läuft wieder")
            continue
        if vm["status"] != "stopped" or not old:
            continue                                      # Node nicht erreichbar, angehalten, gerade erst entdeckt
        if old["status"] == "running":
            db.execute("UPDATE proxmox_vms SET down_since = ?, down_alert = 0, down_note = '' "
                       "WHERE cluster_id = ? AND vmid = ?", (at, *key))
            continue
        if not vm["down_since"] or vm["down_alert"] or vm["down_note"]:
            continue
        reason = expected.vm_reason(db, *key, at)
        if reason and not reason.startswith("von syschecker ausgeschaltet"):
            continue                                      # Aufgabe an der VM läuft oder ist eben fertig: abwarten
        reason = reason or _stopped_in_proxmox(client, vm, vm["down_since"] - LOOKBACK)
        if reason:
            db.execute("UPDATE proxmox_vms SET down_note = ? WHERE cluster_id = ? AND vmid = ?", (reason[:300], *key))
            continue
        busy = _meanwhile(db, vm["down_since"])
        note = f"Gleichzeitig lief in syschecker: {busy}" if busy else ""
        db.execute("UPDATE proxmox_vms SET down_alert = 1, down_note = ? WHERE cluster_id = ? AND vmid = ?",
                   (note[:500], *key))
        if notifier and not vm["host_id"]:
            notifier.emit("vm_stopped", f"{name} läuft unerwartet nicht mehr",
                          "Weder syschecker noch Proxmox haben sie ausgeschaltet. Entweder hat sich das Gastsystem selbst "
                          f"heruntergefahren, oder der VM-Prozess auf {vm['node']} wurde beendet (z. B. Arbeitsspeicher "
                          "des Nodes voll)." + (f"\n{note}" if note else ""))
