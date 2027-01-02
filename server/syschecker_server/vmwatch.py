"""VMs, die plötzlich nicht mehr laufen: erkennen, einordnen, melden.

Proxmox meldet jede Minute den Status aller VMs. Lief eine VM eben noch und ist jetzt aus, fragt syschecker nach dem
Grund – erst beim nächsten Abgleich (ein Neustart ist dann vorbei):

- syschecker hat sie selbst ausgeschaltet, oder eine Aufgabe an der VM läuft noch: kein Alarm.
- In Proxmox steht eine Aufgabe zum Herunterfahren oder Stoppen: kein Alarm, aber an der VM steht, wer es war.
- Sonst hat sich das Gastsystem selbst ausgeschaltet, oder der VM-Prozess wurde beendet (z. B. weil dem Node der
  Arbeitsspeicher ausging): Meldung „VM läuft unerwartet nicht mehr“ samt den Aufgaben, die syschecker gerade ausführte.

Ist für die VM „Automatisch starten“ eingeschaltet, startet syschecker sie im letzten Fall wieder: höchstens einmal je
Ausfall und nicht öfter als alle AUTO_PAUSE Sekunden (sonst liefe eine kaputte VM im Kreis), nur mit genug freiem
Arbeitsspeicher auf dem Node – bis dahin wartet es – und nie im Wartungsmodus oder während einer Aufgabe an der VM.

Maschinen mit Agent meldet schon „Host meldet sich nicht mehr“ – bei ihnen steht der Grund nur an
der VM – außer der automatische Start ist eingeschaltet, dann kommt auch hier eine Meldung.
"""

from __future__ import annotations

from urllib.parse import quote

from . import expected, maintenance, proxmox
from .db import Database

STOP_TASKS = {"qmshutdown", "qmstop", "qmsuspend", "vzshutdown", "vzstop", "vzsuspend", "hastop", "stopall"}
START_TASKS = {"qmstart", "qmreboot", "qmresume", "vzstart", "vzreboot", "vzresume", "hastart", "startall"}
PLAN_TASKS = ("vm_backup_plan", "vm_snapshot_plan", "vm_restore_test", "vm_backup_now", "vm_snapshot")
LOOKBACK = 3600                        # so weit zurück zählt eine Stopp-Aufgabe in Proxmox
AROUND = 300                           # so kurz vorher beendete syschecker-Aufgaben stehen mit in der Meldung
BOOTING = 900                          # so lange nach dem Start belegt eine VM ihren Arbeitsspeicher noch nicht ganz
AUTO_PAUSE = 6 * 3600                  # Abstand zwischen zwei automatischen Starts derselben VM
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


def _start(db: Database, cluster: dict, client, vm: dict) -> None:
    from . import tasks
    key = (cluster["id"], vm["vmid"])
    title = f"VM {vm['vmid']} {vm['name']}: automatisch starten".replace("  ", " ")
    with tasks.track(db, "vm_action", title, "syschecker", f"{cluster['name']}/{vm['vmid']}",
                     f"/vms/{cluster['id']}/{vm['vmid']}") as tid:
        tasks.log_line(db, tid, "VM lief unerwartet nicht mehr und wird wieder gestartet")
        proxmox.start_vm(client, vm["node"], vm["vmid"], lambda t: tasks.log_line(db, tid, t), vm["kind"])
    db.execute("UPDATE proxmox_vms SET status = 'running' WHERE cluster_id = ? AND vmid = ?", key)      # bis zum Abgleich


def auto_start(db: Database, cluster: dict, client, vm: dict, at: int) -> tuple[str, bool]:
    """Unerwartet ausgefallene VM wieder starten, wenn das für sie eingeschaltet ist und gerade geht.
    -> (Text für Meldung und VM-Seite, gescheitert). Leerer Text = nichts zu tun."""
    from .restoretest import node_memory
    last = vm["auto_start_at"] or 0
    if not vm["auto_start"] or last >= vm["down_since"]:
        return "", False                                  # aus, oder für diesen Ausfall schon versucht
    if at - last < AUTO_PAUSE:
        return "Automatischer Start wartet: Der letzte ist keine 6 Stunden her.", False
    if maintenance.active_id(db, vm["host_id"]):
        return "Automatischer Start wartet auf das Ende der Wartung.", False
    if expected.vm_reason(db, cluster["id"], vm["vmid"], at):
        return "Automatischer Start wartet auf eine Aufgabe an der VM.", False
    try:
        cfg = client.vm_config(vm["node"], vm["vmid"], vm["kind"]) or {}
        total, free, reserve = node_memory(client, vm["node"])
    except proxmox.ProxmoxError as e:
        return f"Automatischer Start wartet: Proxmox antwortet nicht ({str(e)[:150]})", False
    if cfg.get("lock"):
        return f"Automatischer Start wartet: Die VM ist in Proxmox gesperrt ({cfg['lock']}).", False
    # Eben gestartete VMs füllen ihren Arbeitsspeicher erst noch – sonst würden zwei Starts nacheinander zu viel vergeben
    free -= sum(max(0, int(v["maxmem"] or 0) - int(v["mem"] or 0)) for v in db.query(
        "SELECT mem, maxmem FROM proxmox_vms WHERE cluster_id = ? AND node = ? AND vmid != ? AND status = 'running' "
        "AND uptime < ?", (cluster["id"], vm["node"], vm["vmid"], BOOTING)))
    need = int(vm["maxmem"] or 0) + reserve
    if total and free < need:
        gb = 1024 ** 3
        return (f"Automatischer Start wartet auf Arbeitsspeicher: Auf {vm['node']} sind {max(0, free) / gb:.1f} GB frei, nötig "
                f"sind {need / gb:.1f} GB (mit {reserve / gb:.1f} GB Reserve).", False)
    db.execute("UPDATE proxmox_vms SET auto_start_at = ? WHERE cluster_id = ? AND vmid = ?",
               (at, cluster["id"], vm["vmid"]))
    try:
        _start(db, cluster, client, vm)
    except proxmox.ProxmoxError as e:
        return f"Automatischer Start fehlgeschlagen: {str(e)[:200]}", True
    return "syschecker hat sie automatisch wieder gestartet.", False


def _try_start(db: Database, cluster: dict, client, vm: dict, at: int) -> tuple[str, bool]:
    text, failed = auto_start(db, cluster, client, vm, at)
    if text and text != vm["auto_start_note"]:
        db.execute("UPDATE proxmox_vms SET auto_start_note = ? WHERE cluster_id = ? AND vmid = ?",
                   (text[:400], cluster["id"], vm["vmid"]))
    return text, failed


def check(db: Database, cluster: dict, client, known: dict, at: int) -> None:
    """Nach jedem Abgleich: ``known`` ist der Stand davor ({vmid: Zeile})."""
    for vm in db.query("SELECT * FROM proxmox_vms WHERE cluster_id = ? AND template = 0", (cluster["id"],)):
        old = known.get(vm["vmid"])
        key = (cluster["id"], vm["vmid"])
        name = f"VM {vm['vmid']} {vm['name']}".strip()
        if vm["status"] == "running":
            if vm["down_since"]:
                db.execute("UPDATE proxmox_vms SET down_since = NULL, down_alert = 0, down_note = '', auto_start_note = '' "
                           "WHERE cluster_id = ? AND vmid = ?", key)
                if vm["down_alert"] and (vm["auto_start"] or not vm["host_id"]) and notifier:
                    notifier.emit("vm_running", f"{name} läuft wieder",
                                  "Automatisch gestartet von syschecker." if (vm["auto_start_at"] or 0) >= vm["down_since"]
                                  else "", vm=key)
            continue
        if vm["status"] != "stopped" or not old:
            continue                                      # Node nicht erreichbar, angehalten, gerade erst entdeckt
        if old["status"] == "running":
            db.execute("UPDATE proxmox_vms SET down_since = ?, down_alert = 0, down_note = '', auto_start_note = '' "
                       "WHERE cluster_id = ? AND vmid = ?", (at, *key))
            continue
        if vm["down_since"] and vm["down_alert"]:
            text, failed = _try_start(db, cluster, client, vm, at)      # wartete noch, z. B. auf Arbeitsspeicher
            if failed and notifier:
                notifier.emit("vm_stopped", f"{name} ist aus – automatischer Start fehlgeschlagen", text, vm=key)
            continue
        if not vm["down_since"] or vm["down_note"]:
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
        started, _ = _try_start(db, cluster, client, vm, at)
        if notifier and (vm["auto_start"] or not vm["host_id"]):
            notifier.emit("vm_stopped", f"{name} läuft unerwartet nicht mehr",
                          "Weder syschecker noch Proxmox haben sie ausgeschaltet. Entweder hat sich das Gastsystem selbst "
                          f"heruntergefahren, oder der VM-Prozess auf {vm['node']} wurde beendet (z. B. Arbeitsspeicher "
                          "des Nodes voll)." + (f"\n{note}" if note else "") + (f"\n{started}" if started else ""), vm=key)
