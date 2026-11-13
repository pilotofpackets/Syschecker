"""VM-Sicherungspläne: automatische Backups (vzdump, auch an einen zweiten Ort) und rollierende Snapshots.

Backups gehen an vorher definierte Sicherungsziele (backuptargets.py): Ziel 1 ist ein Proxmox-Storage (z. B. PBS),
der optionale zweite Ort ein weiterer Proxmox-Storage oder ein externes Ziel (S3, SFTP, FTP – Upload per Hook auf
den Nodes). Aufbewahrung: Proxmox-Storages per prune-backups keep-last=N, externe Ziele behalten die letzten N je VM.
Snapshots heißen auto<Plan>_<Zeit>, ältere über N werden gelöscht. Wiederherstellungstests: restoretest.py.
"""

from __future__ import annotations

import logging
import re
import threading
from datetime import datetime

from . import backuptargets, proxmox, restoretest
from .db import Database, now

log = logging.getLogger("syschecker.vmpolicy")
KINDS = {"backup": "Backup (vzdump)", "snapshot": "Snapshot (rollierend)", "restore_test": "Wiederherstellungstest"}
DAYS = "1234567"
DAY_NAMES = {"1": "Mo", "2": "Di", "3": "Mi", "4": "Do", "5": "Fr", "6": "Sa", "7": "So"}
TARGET_RE = re.compile(r"^(all|cluster:\d+|group:[^\n]{1,80}|tag:[A-Za-z0-9_.-]{1,40}|vms:[\d/,\s]{1,2000})$")
notifier = None                       # wird in main.py gesetzt
_running: set = set()
_lock = threading.Lock()


def clean(form, db: Database | None = None) -> dict:
    from .scheduling import parse_time
    name = str(form.get("name") or "").strip()[:80]
    if not name:
        raise ValueError("Name fehlt")
    kind = form.get("kind") or "backup"
    if kind not in KINDS:
        raise ValueError("Art: Backup, Snapshot oder Wiederherstellungstest")
    target = str(form.get("target_custom") or "").strip() or str(form.get("target") or "all").strip()
    if not TARGET_RE.match(target):
        raise ValueError("Ungültige Auswahl der VMs")
    t1 = t2 = None
    if kind == "backup":
        t1 = backuptargets.get(db, form.get("target1_id") or 0) if db else None
        if not t1 or t1["type"] != "pve":
            raise ValueError("Backup-Ziel wählen (ein Proxmox-Storage – vorher unter „Sicherungsziele“ anlegen)")
        if form.get("target2_id"):
            t2 = backuptargets.get(db, form.get("target2_id"))
            if not t2:
                raise ValueError("Zweiter Ort: unbekanntes Sicherungsziel")
            if t2["id"] == t1["id"]:
                raise ValueError("Zweiter Ort muss ein anderes Ziel sein")
    h, m = parse_time(str(form.get("time") or "01:30"))
    days = "".join(d for d in DAYS if d in (form.getlist("days") if hasattr(form, "getlist") else form.get("days") or ""))
    if not days:
        raise ValueError("Mindestens einen Wochentag wählen")
    keep, keep2 = int(form.get("keep") or 7), int(form.get("keep2") or 7)
    if not (1 <= keep <= 365 and 1 <= keep2 <= 365):
        raise ValueError("Aufbewahrung: 1–365")
    restore_storage = str(form.get("restore_storage") or "").strip()
    if restore_storage and not restoretest.STORAGE_RE.match(restore_storage):
        raise ValueError("Test-Storage: ungültiger Name")
    try:
        count, wait = int(form.get("restore_count") or 1), int(form.get("restore_timeout") or 300)
    except ValueError:
        raise ValueError("Wiederherstellungstest: Zahl erwartet") from None
    if not (1 <= count <= 20 and 60 <= wait <= 3600):
        raise ValueError("Wiederherstellungstest: 1–20 VMs je Lauf, Wartezeit 60–3600 s")
    return {"restore_storage": restore_storage, "restore_count": count, "restore_timeout": wait,"name": name, "enabled": 1 if form.get("enabled") else 0, "kind": kind, "target": target,
            "target1_id": t1["id"] if t1 else None, "keep": keep,
            "target2_id": t2["id"] if t2 else None, "keep2": keep2,
            "time": f"{h:02d}:{m:02d}", "days": days}


def save(db: Database, p: dict, pid: int | None = None) -> int:
    cols = ("name", "enabled", "kind", "target", "target1_id", "keep", "target2_id", "keep2", "time", "days",
            "restore_storage", "restore_count", "restore_timeout")
    if pid:
        db.execute(f"UPDATE vm_policies SET {', '.join(c + ' = ?' for c in cols)} WHERE id = ?",
                   tuple(p[c] for c in cols) + (pid,))
        return pid
    return int(db.execute(f"INSERT INTO vm_policies({', '.join(cols)}, created_at) VALUES({', '.join('?' * len(cols))}, ?)",
                          tuple(p[c] for c in cols) + (now(),)).lastrowid)


def policies(db: Database) -> list[dict]:
    backuptargets.migrate(db)
    return db.query("SELECT * FROM vm_policies ORDER BY name")


def vms_for(db: Database, target: str) -> list[dict]:
    """VMs (keine Templates) für die Auswahl eines Plans."""
    rows = db.query("SELECT v.*, c.name AS cluster FROM proxmox_vms v JOIN proxmox_clusters c ON c.id = v.cluster_id "
                    "WHERE v.template = 0 ORDER BY c.name, v.vmid")
    if target == "all":
        return rows
    kind, _, value = target.partition(":")
    if kind == "cluster":
        return [r for r in rows if str(r["cluster_id"]) == value]
    if kind == "tag":
        return [r for r in rows if value.lower() in {t.strip().lower() for t in
                                                     (r["tags"] or "").replace(",", ";").split(";")}]
    if kind == "group":
        from . import groups
        g = groups.get_group(db, value)
        ids = {h["id"] for h in groups.members(db, g)} if g else set()
        return [r for r in rows if r["host_id"] in ids]
    if kind == "vms":
        wanted = {tuple(x.strip().split("/")) for x in value.split(",") if "/" in x}
        return [r for r in rows if (str(r["cluster_id"]), str(r["vmid"])) in wanted]
    return []


def due(db: Database, p: dict, at: float) -> bool:
    from .scheduling import CATCH_UP, timezone
    if not p["enabled"]:
        return False
    local = datetime.fromtimestamp(at, timezone(db))
    if str(local.isoweekday()) not in p["days"]:
        return False
    h, m = (int(x) for x in p["time"].split(":"))
    slot = local.replace(hour=h, minute=m, second=0, microsecond=0).timestamp()
    return slot <= at and p["last_run"] < slot and at - slot <= CATCH_UP


def _record(db: Database, pid: int, vm: dict, ok: bool, message: str) -> None:
    db.execute("INSERT INTO vm_policy_runs(policy_id, ts, vm, ok, message) VALUES(?, ?, ?, ?, ?)",
               (pid, now(), f"{vm['cluster']}/{vm['vmid']} {vm['name'] or ''}".strip(), 1 if ok else 0, message[:500]))


def run(db: Database, p: dict, client_for=None) -> tuple[int, int]:
    """Plan einmal ausführen (blockierend). -> (erfolgreich, fehlgeschlagen)"""
    from .vms import _client_for
    client_for = client_for or (lambda vm: _client_for(db, vm, timeout=60))
    if p["kind"] == "restore_test":
        ok, bad = restoretest.run(db, p, client_for)
        db.execute("UPDATE vm_policies SET last_result = ? WHERE id = ?",
                   (f"{ok} ok" + (f", {bad} fehlgeschlagen" if bad else "") + f" ({datetime.now():%d.%m. %H:%M})",
                    p["id"]))
        return ok, bad
    ok = bad = 0
    stamp = datetime.now().strftime("%Y%m%d%H%M%S")
    for vm in vms_for(db, p["target"]):
        try:
            client = client_for(vm)
            proxmox.locate(db, vm, client)
            if p["kind"] == "backup":
                msg = "gesichert auf " + " und ".join(_backup(db, client, vm, p))
            else:
                prefix = f"auto{p['id']}_"
                existing = {s["name"] for s in client.snapshots(vm["node"], vm["vmid"], vm.get("kind") or "qemu")}
                name, n = prefix + stamp, 1
                while name in existing:                        # zweimal in derselben Sekunde
                    n += 1
                    name = f"{prefix}{stamp}_{n}"
                upid = client.snapshot_create(vm["node"], vm["vmid"], name, f"syschecker-Plan {p['name']}",
                                              vm.get("kind") or "qemu")
                client.wait_task(vm["node"], upid, timeout=1800)
                own = [s for s in client.snapshots(vm["node"], vm["vmid"], vm.get("kind") or "qemu")
                       if s["name"].startswith(prefix)]
                removed = []
                for s in sorted(own, key=lambda s: s["time"])[:-p["keep"]] if len(own) > p["keep"] else []:
                    upid = client.snapshot_delete(vm["node"], vm["vmid"], s["name"], vm.get("kind") or "qemu")
                    client.wait_task(vm["node"], upid, timeout=1800)
                    removed.append(s["name"])
                msg = f"Snapshot {name}" + (f", {len(removed)} alte entfernt" if removed else "")
            _record(db, p["id"], vm, True, msg)
            ok += 1
        except (proxmox.ProxmoxError, OSError, ValueError) as e:
            _record(db, p["id"], vm, False, str(e))
            bad += 1
    result = f"{ok} ok" + (f", {bad} fehlgeschlagen" if bad else "") + f" ({datetime.now():%d.%m. %H:%M})"
    db.execute("UPDATE vm_policies SET last_result = ? WHERE id = ?", (result, p["id"]))
    if bad and notifier:
        notifier.emit("backup_failed", f"VM-Sicherungsplan „{p['name']}“: {bad} VM(s) fehlgeschlagen",
                      "Details: Proxmox → Sicherung")
    db.execute("DELETE FROM vm_policy_runs WHERE ts < ?", (now() - 90 * 86400,))
    return ok, bad


def _backup(db: Database, client, vm: dict, p: dict) -> list[str]:
    t1, t2 = backuptargets.get(db, p.get("target1_id")), backuptargets.get(db, p.get("target2_id"))
    if not t1:
        raise ValueError("Plan hat kein Backup-Ziel (Sicherungsziel gelöscht?)")
    storages = {s["storage"]: s for s in client.backup_storages(vm["node"])}

    def dump(storage: str, keep: int, compress: str = "zstd") -> list[str]:
        st = storages.get(storage)
        if not st:
            raise proxmox.ProxmoxError(f"Storage {storage} auf Node {vm['node']} nicht gefunden "
                                       "(Inhaltstyp „VZDump backup file“ oder PBS)")
        upid = client.vzdump(vm["node"], vm["vmid"], storage, f"syschecker-Plan {p['name']}",
                             pbs=st["type"] == "pbs", prune=f"keep-last={keep}", compress=compress)
        client.wait_task(vm["node"], upid, timeout=6 * 3600)
        return client.task_log(vm["node"], upid)

    done = []
    log1 = dump(t1["cfg"]["storage"], p["keep"])
    done.append(f"{t1['cfg']['storage']} (letzte {p['keep']})")
    if t2 and t2["type"] == "pve":
        dump(t2["cfg"]["storage"], p["keep2"])
        done.append(f"{t2['cfg']['storage']} (letzte {p['keep2']})")
    elif t2:
        via = t2["cfg"]["via_storage"]
        if storages.get(via, {}).get("type") == "pbs":
            raise ValueError(f"Zwischenablage {via} ist ein PBS – für externe Ziele einen Verzeichnis-Storage nehmen")
        # Ist die Zwischenablage zugleich Ziel 1, hat der Hook schon beim ersten Lauf hochgeladen.
        # Borg/Restic deduplizieren nur unkomprimierte Sicherungen gut: dann belegt jeder Lauf nur die Änderungen
        dedup = t2["type"] in backuptargets.NATIVE_CRYPT
        log = log1 if via == t1["cfg"]["storage"] else dump(via, 1, "0" if dedup else "zstd")
        items = backuptargets.parse_inventory(log)      # was am Ziel liegt (Seite „Zurückholen“)
        if items is not None:
            backuptargets.save_inventory(db, t2["id"], items)
        checked = backuptargets.check_result(log)       # gründliche Prüfung am Ziel (alle paar Tage im Hook)
        if checked:
            backuptargets.record_check(db, t2, *checked, notifier=notifier)
        err = backuptargets.check_upload(log)
        if err:
            raise ValueError(f"{t2['name']}: {err}")
        done.append(f"{t2['name']} (letzte {t2['cfg']['keep']})")
    return done


def start(db: Database, p: dict) -> bool:
    """Im Hintergrund ausführen; False, wenn der Plan gerade läuft."""
    with _lock:
        if p["id"] in _running:
            return False
        _running.add(p["id"])
    db.execute("UPDATE vm_policies SET last_run = ?, last_result = 'läuft …' WHERE id = ?", (now(), p["id"]))

    def go():
        try:
            run(db, p)
        except Exception:  # noqa: BLE001
            log.exception("VM-Sicherungsplan %s", p["name"])
        finally:
            with _lock:
                _running.discard(p["id"])
    threading.Thread(target=go, name=f"vm-policy-{p['id']}", daemon=True).start()
    return True


def scheduled_task(db: Database):
    def tick(at: float) -> None:
        for p in policies(db):
            if due(db, p, at):
                start(db, p)
    return tick


def describe_target(db: Database, target: str) -> str:
    if target == "all":
        return "alle VMs"
    kind, _, value = target.partition(":")
    if kind == "cluster":
        c = proxmox.get_cluster(db, int(value)) or {}
        return f"Umgebung {c.get('name', value)}"
    return {"group": "Gruppe ", "tag": "Proxmox-Tag "}.get(kind, "VMs ") + value

