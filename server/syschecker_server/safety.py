"""Sicherheitsnetz für Proxmox-VMs.

- **Snapshot vor Updates**: Bevor ein Update-Job (upgrade, full_upgrade, install, remove, autoremove) an den
  Agent eines Hosts geht, der eine Proxmox-VM ist, legt syschecker einen Snapshot ``sc-auto-JJJJMMTT-HHMMSS`` an
  und liefert den Job erst danach aus. Mehrere Update-Jobs innerhalb von 30 Minuten teilen sich einen Snapshot.
  Alte automatische Snapshots werden aufgeräumt (Anzahl und Höchstalter); andere Snapshots bleiben unberührt.
  Schlägt der Snapshot fehl, wird das Update standardmäßig nicht ausgeführt.
  Ist die VM gerade **gesperrt** (Backup läuft, Snapshot, Verschieben, Klonen …), schlägt der Job nicht fehl: Er
  wartet, syschecker versucht es alle ``LOCK_RETRY`` Sekunden erneut und liefert das Update aus, sobald die Sperre weg
  ist (Wartungsfenster gelten weiter). Nach ``LOCK_WAIT`` gibt er mit Hinweis auf.
- **Backup vor dem Neu-Aufsetzen**: Ein Snapshot würde beim Löschen der VM mit verschwinden, deshalb sichert
  syschecker die VM vorher einmalig per vzdump auf einen Backup-Storage (auch PBS). Schlägt das fehl, bleibt die
  alte VM unangetastet.
"""

from __future__ import annotations

import json
import logging
import re
import threading
import time

from . import backuptargets, proxmox, runlock, staging, usertz
from .db import JOB_TYPES, UPDATE_JOB_TYPES, Database, now

log = logging.getLogger("syschecker.safety")

SNAP_PREFIX = "sc-auto-"
GUARD_PREFIX = "sc-guard-"           # geprüfte Updates (updateguard)
SNAPSHOT_JOB_TYPES = UPDATE_JOB_TYPES
REUSE = 30 * 60
SNAPSHOT_TIMEOUT = 15 * 60
BACKUP_TIMEOUT = 4 * 3600
DEFAULTS = {"snapshot": True, "keep": 3, "max_days": 14, "on_error": "block", "backup_rebuild": True,
            "guard": True, "guard_rollback": True, "guard_wait": 180}
ON_ERROR = {"block": "Update nicht ausführen (Job schlägt fehl)", "continue": "Update trotzdem ausführen"}
LOCK_RETRY = 120                     # gesperrte VM: alle 2 min erneut versuchen
LOCK_WAIT = 8 * 3600                 # … höchstens so lange, dann aufgeben
LOCK_TEXT = {"backup": "Backup läuft", "snapshot": "Snapshot wird erstellt", "snapshot-delete": "Snapshot wird gelöscht",
             "rollback": "wird auf einen Snapshot zurückgesetzt", "migrate": "wird verschoben", "clone": "wird geklont",
             "create": "wird angelegt", "disk": "Platte wird geändert", "suspending": "wird angehalten",
             "suspended": "angehalten", "copy": "wird kopiert", "mounted": "Platte eingehängt", "config": "Konfiguration gesperrt"}

notifier = None            # wird in main.py gesetzt
_running = runlock.Guard("snapshot-host", ttl=1800)    # Host-IDs, für die gerade ein Snapshot entsteht


# --------------------------------------------------------------------------
# Einstellungen
# --------------------------------------------------------------------------

def config(db: Database) -> dict:
    cfg = dict(DEFAULTS)
    try:
        cfg.update(json.loads(db.get_setting("pve_safety") or "{}"))
    except ValueError:
        pass
    return cfg


def save_config(db: Database, form: dict) -> dict:
    def number(key, low, high):
        try:
            return max(low, min(high, int(str(form.get(key) or DEFAULTS[key]).strip())))
        except ValueError:
            raise ValueError(f"{key}: Zahl erwartet")
    cfg = {"snapshot": bool(form.get("snapshot")), "keep": number("keep", 1, 20),
           "max_days": number("max_days", 0, 365),
           "on_error": form.get("on_error") if form.get("on_error") in ON_ERROR else "block",
           "backup_rebuild": bool(form.get("backup_rebuild")),
           "guard": bool(form.get("guard")), "guard_rollback": bool(form.get("guard_rollback")),
           "guard_wait": number("guard_wait", 0, 900)}
    db.set_setting("pve_safety", json.dumps(cfg))
    return cfg


# --------------------------------------------------------------------------
# Snapshot vor Updates
# --------------------------------------------------------------------------

# --------------------------------------------------------------------------
# Gesperrte VM (Backup läuft …): warten statt scheitern
# --------------------------------------------------------------------------

def lock_from_error(msg: str) -> str:
    """„VM is locked (backup)“ -> "backup"; Sperrdatei-Timeout -> "config"; sonst ""."""
    m = re.search(r"\bis locked \(([\w-]+)\)", msg or "")
    if m:
        return m.group(1)
    return "config" if re.search(r"can't lock file|got timeout", msg or "", re.I) else ""


def lock_text(lock: str) -> str:
    return LOCK_TEXT.get(lock, lock or "gesperrt")


def waiting(state: str) -> str | None:
    """pre_snapshot = "waiting:<sperre>" -> Sperre (z. B. "backup"), sonst None"""
    return state[8:] if (state or "").startswith("waiting:") else None


def mark_waiting(db: Database, job: dict, lock: str) -> None:
    """Job bleibt ausstehend; beim nächsten Abruf des Agents (frühestens nach LOCK_RETRY) neuer Versuch.
    lock_wait_since bleibt beim ersten Mal stehen (für die Höchstdauer)."""
    db.execute("UPDATE jobs SET pre_snapshot = ?, pre_snapshot_at = ?, lock_wait_since = COALESCE(lock_wait_since, ?) "
               "WHERE id = ? AND status = 'pending'", (f"waiting:{lock}", now(), now(), job["id"]))
    log.info("VM von Job %s gesperrt (%s) – Update wartet", job["id"], lock)


def vm_lock(client, vm: dict) -> str:
    """Aktuelle Sperre der VM laut Proxmox ("" = frei)."""
    try:
        return str((client.vm_config(vm["node"], vm["vmid"], vm.get("kind") or "qemu") or {}).get("lock") or "")
    except proxmox.ProxmoxError:
        return ""                         # Abfrage klappt nicht: der Snapshot selbst meldet die Sperre


def _wait_gate(db: Database, host: dict, job: dict) -> bool | None:
    """Wartender Job (VM war gesperrt): None = jetzt neu versuchen, False = weiter warten (oder aufgegeben)."""
    lock = waiting(job.get("pre_snapshot") or "")
    if lock is None:
        return None
    since = int(job.get("lock_wait_since") or job.get("pre_snapshot_at") or now())
    if now() - since > LOCK_WAIT:
        msg = (f"Die VM war {LOCK_WAIT // 3600} Stunden lang gesperrt ({lock_text(lock)}) – das Update wurde NICHT "
               f"ausgeführt. Läuft das Backup so lange? Job später „erneut ausführen“.")
        db.execute("UPDATE jobs SET status = 'failed', pre_snapshot = ?, finished_at = ?, output = ? "
                   "WHERE id = ? AND status = 'pending'", (f"failed:VM gesperrt ({lock})", now(), msg, job["id"]))
        if notifier:
            notifier.emit("job_failed", f"{host.get('hostname')}: Update nicht ausgeführt – VM gesperrt",
                          msg, host=host)
        return False
    if now() - int(job.get("pre_snapshot_at") or since) < LOCK_RETRY:
        return False
    return None


RETRY_DAYS = 7                       # so alte Fehlschläge wegen gesperrter VM noch automatisch wiederholen


def retry_locked_failures(db: Database, at: float | None = None) -> list[int]:
    """Update-Jobs, die an einer gesperrten VM gescheitert sind („VM is locked (backup)“ – vor dem Warten auf die
    Sperre), einmal automatisch neu anlegen. Der neue Job wartet bei Bedarf auf die Sperre und auf das Wartungsfenster.
    Nicht, wenn danach schon derselbe Auftrag gelaufen ist oder ansteht; nicht nach dem Aufgeben (8 h gesperrt);
    nie auf Proxmox-Nodes. -> neue Job-IDs"""
    from . import updateguard
    at = at or now()
    types = tuple(SNAPSHOT_JOB_TYPES) + tuple(updateguard.GUARD_TYPES)
    marks = ",".join("?" * len(types))
    rows = db.query(
        f"SELECT j.id, j.host_id, j.type, j.params_json, j.immediate, j.pre_snapshot, j.output, h.hostname, h.pve_node "
        f"FROM jobs j JOIN hosts h ON h.id = j.host_id WHERE j.status = 'failed' AND j.resolved_by IS NULL "
        f"AND j.auto_retry_id IS NULL AND j.finished_at >= ? AND j.type IN ({marks}) "
        f"AND (j.pre_snapshot LIKE 'failed:%is locked (%' OR j.output LIKE '%is locked (%') ORDER BY j.id",
        (int(at - RETRY_DAYS * 86400),) + types)
    created = []
    for r in rows:
        if r["pve_node"] or not lock_from_error((r["pre_snapshot"] or "") + "\n" + (r["output"] or "")):
            continue
        newer = db.one("SELECT id FROM jobs WHERE host_id = ? AND type = ? AND params_json = ? AND id > ? "
                       "AND status IN ('pending', 'running', 'success', 'draft') ORDER BY id LIMIT 1",
                       (r["host_id"], r["type"], r["params_json"], r["id"]))
        if newer:                          # schon nachgeholt (z. B. Zeitplan der nächsten Nacht)
            db.execute("UPDATE jobs SET auto_retry_id = ? WHERE id = ? AND auto_retry_id IS NULL", (newer["id"], r["id"]))
            continue
        # erst markieren (nur ein Server legt den neuen Job an), dann anlegen
        if db.execute("UPDATE jobs SET auto_retry_id = 0 WHERE id = ? AND auto_retry_id IS NULL", (r["id"],)).rowcount != 1:
            continue
        try:
            new_id = db.create_job(r["host_id"], r["type"], json.loads(r["params_json"] or "{}"),
                                   created_by=f"automatisch: Wiederholung von #{r['id']} (VM war gesperrt)",
                                   immediate=bool(r["immediate"]))
        except ValueError as e:
            log.info("Job %s nicht wiederholt: %s", r["id"], e)
            continue
        db.execute("UPDATE jobs SET auto_retry_id = ? WHERE id = ?", (new_id, r["id"]))
        db.audit("syschecker", "job.retry", f"#{new_id} = #{r['id']} {r['type']} auf {r['hostname']} (VM war gesperrt)")
        created.append(new_id)
    return created


def retry_task(db: Database):
    """Scheduler: alle 10 Minuten wegen VM-Sperre gescheiterte Updates nachholen."""
    last = {"at": 0.0}

    def lock_retry_tick(at: float) -> None:
        if at - last["at"] < 600:
            return
        last["at"] = at
        retry_locked_failures(db, at)
    return lock_retry_tick


def gate(db: Database, host: dict, job: dict) -> bool:
    """Für deliver_filter: False hält einen Update-Job zurück, bis der Snapshot fertig ist."""
    from . import updateguard
    if _wait_gate(db, host, job) is False:
        return False                      # VM gesperrt (Backup …): später erneut versuchen
    if job["type"] in updateguard.GUARD_TYPES:
        return updateguard.gate(db, host, job)       # Docker/Git: Snapshot, Prüfung, löschen oder zurückspielen
    if job["type"] not in SNAPSHOT_JOB_TYPES:
        return True
    state = job.get("pre_snapshot") or ""
    if state.startswith(("ok:", "reused:", "failed:")):
        return True                       # failed: nur bei „trotzdem ausführen“, sonst ist der Job schon beendet
    cfg = config(db)
    if not cfg["snapshot"]:
        return True
    from . import vms
    vm = vms.vm_for_host(db, host["id"])
    if not vm or vm["template"]:
        return True
    # eine Sperre je Host: läuft schon (für diesen oder einen anderen Job des Hosts) -> warten
    if not _running.add(db, host["id"], owner=str(job["id"])):
        return False
    recent = db.one("SELECT pre_snapshot FROM jobs WHERE host_id = ? AND pre_snapshot LIKE 'ok:%' "
                    "AND pre_snapshot_at >= ? ORDER BY pre_snapshot_at DESC LIMIT 1",
                    (host["id"], now() - REUSE))
    if recent:
        _running.discard(db, host["id"])
        db.execute("UPDATE jobs SET pre_snapshot = ?, pre_snapshot_at = ? WHERE id = ?",
                   ("reused:" + recent["pre_snapshot"][3:], now(), job["id"]))
        return True
    db.execute("UPDATE jobs SET pre_snapshot = 'pending' WHERE id = ?", (job["id"],))
    threading.Thread(target=_take, args=(db, dict(job), dict(host), vm, cfg), name=f"snapshot-{job['id']}",
                     daemon=True).start()
    return False


def snapshot_name(ts: float | None = None) -> str:
    return SNAP_PREFIX + time.strftime("%Y%m%d-%H%M%S", time.localtime(ts or time.time()))


def take_snapshot(db: Database, vm: dict, description: str, client=None) -> str:
    cluster = proxmox.get_cluster(db, vm["cluster_id"])
    if not cluster:
        raise proxmox.ProxmoxError("Proxmox-Umgebung der VM existiert nicht mehr")
    client = client or proxmox.ProxmoxClient(cluster, timeout=60)
    proxmox.locate(db, vm, client)
    name = snapshot_name()
    upid = client.snapshot_create(vm["node"], vm["vmid"], name, description, vm["kind"])
    client.wait_task(vm["node"], upid, timeout=SNAPSHOT_TIMEOUT)
    return name


def _take(db: Database, job: dict, host: dict, vm: dict, cfg: dict) -> None:
    jtype = JOB_TYPES.get(job["type"], job["type"])
    try:
        cluster = proxmox.get_cluster(db, vm["cluster_id"])
        client = proxmox.ProxmoxClient(cluster, timeout=60) if cluster else None
        if client:
            proxmox.locate(db, vm, client)
            lock = vm_lock(client, vm)
            if lock:                      # Backup o. Ä. läuft: nicht dazwischenfunken, später erneut
                mark_waiting(db, job, lock)
                return
        name = take_snapshot(db, vm, f"syschecker: vor {jtype} (Job #{job['id']})", client)
        db.execute("UPDATE jobs SET pre_snapshot = ?, pre_snapshot_at = ? WHERE id = ?",
                   (f"ok:{name}", now(), job["id"]))
        log.info("Snapshot %s für %s (VM %s) vor Job %s", name, host.get("hostname"), vm["vmid"], job["id"])
        _running.discard(db, host["id"])  # weitere Update-Jobs dürfen schon los, Aufräumen läuft nebenher
        try:
            prune(db, vm, cfg, client)
        except proxmox.ProxmoxError as e:
            log.info("Alte Snapshots von VM %s nicht aufgeräumt: %s", vm["vmid"], e)
    except (proxmox.ProxmoxError, OSError) as e:
        msg = str(e)[:300]
        if lock_from_error(msg):          # in der Zwischenzeit gesperrt (Backup gestartet): warten statt scheitern
            mark_waiting(db, job, lock_from_error(msg))
            return
        if cfg["on_error"] == "continue":
            db.execute("UPDATE jobs SET pre_snapshot = ? WHERE id = ?", (f"failed:{msg}", job["id"]))
        else:
            db.execute("UPDATE jobs SET status = 'failed', pre_snapshot = ?, finished_at = ?, output = ? "
                       "WHERE id = ? AND status = 'pending'",
                       (f"failed:{msg}", now(), f"Snapshot vor dem Update fehlgeschlagen – das Update wurde NICHT "
                                                f"ausgeführt.\n\n{msg}\n\nAbschalten oder „trotzdem ausführen“: "
                                                f"Verwaltung → Proxmox-Umgebungen → Sicherheitsnetz.", job["id"]))
        if notifier:
            notifier.emit("job_failed", f"{host.get('hostname')}: Snapshot vor {jtype} fehlgeschlagen",
                          msg + ("" if cfg["on_error"] == "continue" else "\nDas Update wurde nicht ausgeführt."),
                          host=host)
    finally:
        _running.discard(db, host["id"])


def prune(db: Database, vm: dict, cfg: dict, client=None) -> list[str]:
    """Automatische Snapshots über der Anzahl bzw. älter als max_days löschen (nur sc-auto-…)."""
    cluster = proxmox.get_cluster(db, vm["cluster_id"])
    client = client or proxmox.ProxmoxClient(cluster, timeout=60)
    proxmox.locate(db, vm, client)
    snaps = client.snapshots(vm["node"], vm["vmid"], vm["kind"])
    auto = [s for s in snaps if (s["name"] or "").startswith(SNAP_PREFIX)]
    doomed = auto[:-cfg["keep"]] if len(auto) > cfg["keep"] else []
    if cfg["max_days"]:
        limit = time.time() - cfg["max_days"] * 86400
        doomed += [s for s in auto[-cfg["keep"]:] if s["time"] and s["time"] < limit]
        # übrig gebliebene Snapshots geprüfter Updates (zurückgespielt oder Löschen fehlgeschlagen)
        doomed += [s for s in snaps if (s["name"] or "").startswith(GUARD_PREFIX) and s["time"] and s["time"] < limit]
    deleted = []
    for s in doomed:
        upid = client.snapshot_delete(vm["node"], vm["vmid"], s["name"], vm["kind"])
        client.wait_task(vm["node"], upid, timeout=SNAPSHOT_TIMEOUT)
        deleted.append(s["name"])
    snaps = client.snapshots(vm["node"], vm["vmid"], vm["kind"])
    db.execute("UPDATE proxmox_vms SET snapshots_json = ? WHERE cluster_id = ? AND vmid = ?",
               (json.dumps(snaps), vm["cluster_id"], vm["vmid"]))
    return deleted


def prune_expired(db: Database) -> int:
    """Regelmäßig (beim Detail-Abgleich): abgelaufene automatische Snapshots aller VMs löschen."""
    cfg = config(db)
    if not cfg["max_days"]:
        return 0
    from . import vms
    limit = time.time() - cfg["max_days"] * 86400
    count = 0
    for vm in vms.list_vms(db):
        if any((s["name"] or "").startswith((SNAP_PREFIX, GUARD_PREFIX)) and s["time"] and s["time"] < limit for s in vm["snapshots"]):
            try:
                count += len(prune(db, vm, cfg))
            except (proxmox.ProxmoxError, OSError) as e:
                log.info("Abgelaufene Snapshots von VM %s nicht gelöscht: %s", vm["vmid"], e)
    return count


def job_note(job: dict) -> str | None:
    """Kurztext für die Jobanzeige."""
    state = job.get("pre_snapshot") or ""
    if state == "pending":
        return "Snapshot wird erstellt …"
    if state.startswith("ok:"):
        return f"Snapshot vorher: {state[3:]}"
    if state.startswith("reused:"):
        return f"Snapshot vorher: {state[7:]} (gemeinsam mit vorherigem Update)"
    if state.startswith("failed:"):
        return f"Snapshot fehlgeschlagen: {state[7:]}"
    if state.startswith("waiting:"):
        since = job.get("lock_wait_since") or job.get("pre_snapshot_at")
        if since:
            return (f"wartet: VM gesperrt ({lock_text(waiting(state))}) seit {usertz.fmt(since, '%H:%M')} – Update "
                    f"folgt automatisch, sobald die Sperre weg ist")
        return f"wartet: VM gesperrt ({lock_text(waiting(state))}) – Update folgt automatisch, sobald die Sperre weg ist"
    if state.startswith("guard:"):
        return f"Snapshot vorher: {state[6:]} (geprüftes Update)" if state[6:] else None
    return None


# --------------------------------------------------------------------------
# Backup vor dem Neu-Aufsetzen
# --------------------------------------------------------------------------

def backup_vm(db: Database, vm: dict, notes: str, client=None) -> str:
    """VM einmalig per vzdump sichern; gibt den Storage zurück."""
    cluster = proxmox.get_cluster(db, vm["cluster_id"])
    if not cluster:
        raise proxmox.ProxmoxError("Proxmox-Umgebung der VM existiert nicht mehr")
    client = client or proxmox.ProxmoxClient(cluster, timeout=60)
    proxmox.locate(db, vm, client)
    storages = client.backup_storages(vm["node"])
    want = (cluster.get("backup_storage") or "").strip()
    if want:
        st = next((s for s in storages if s["storage"] == want), None)
    else:                                  # echte Sicherungs-Storages vor Zwischenablagen, dann der mit dem meisten Platz
        skip = backuptargets.staging_only(db)
        st = max(storages, key=lambda s: (s["storage"] not in skip, s.get("avail") or 0), default=None)
    if not st:
        raise proxmox.ProxmoxError(
            f"Backup-Storage „{want}“ auf Node {vm['node']} nicht gefunden" if want else
            f"Kein Backup-Storage auf Node {vm['node']} (Inhaltstyp „VZDump backup file“ oder PBS)")
    try:
        items = staging.contents(client, vm["node"], st["storage"]) if st["type"] != "pbs" else []
        staging.check_room(st, staging.expected_size(db, None, int(vm["vmid"]), items), True, vm["node"])
    except ValueError as e:                # Platte würde volllaufen: gar nicht erst anfangen
        raise proxmox.ProxmoxError(str(e)) from None
    upid = client.vzdump(vm["node"], vm["vmid"], st["storage"], notes, pbs=st["type"] == "pbs")
    client.wait_task(vm["node"], upid, timeout=BACKUP_TIMEOUT)
    return st["storage"]
