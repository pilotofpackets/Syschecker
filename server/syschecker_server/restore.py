"""VM aus einem Backup wiederherstellen – direkt aus syschecker (über die Proxmox-API).

Zwei Arten:
- ``new``     – als **neue VM** neben der bestehenden (nächste freie VMID, eigener Name, neue MAC-Adressen und
                Hardware-UUID). Die Netzwerkkarten sind standardmäßig getrennt, damit keine IP doppelt im Netz ist –
                etwa um Dateien herauszuholen oder einen Stand anzusehen.
- ``replace`` – die **bestehende VM ersetzen** (gleiche VMID): VM herunterfahren, auf Wunsch vorher den aktuellen
                Stand sichern (Sicherheitsnetz wie beim Neu-Aufsetzen), dann das Backup darüber zurückspielen und die VM
                wieder starten, wenn sie lief. Alles auf der VM nach dem Backup geht dabei verloren.

Jede Wiederherstellung läuft im Hintergrund und steht mit Schritten und Ergebnis in ``vm_restores``.
"""

from __future__ import annotations

import logging
import re
import threading
import uuid
from urllib.parse import quote

from . import proxmox, safety, usertz
from .db import Database, now

log = logging.getLogger("syschecker.restore")
MODES = {"new": "Als neue VM", "replace": "Bestehende VM ersetzen"}
NET_RE = re.compile(r"^net\d+$")
STORAGE_RE = re.compile(r"^[A-Za-z][A-Za-z0-9._-]{0,63}$")
SHUTDOWN_WAIT = 300
notifier = None                       # wird in main.py gesetzt
_running: set = set()
_lock = threading.Lock()


def history(db: Database, cluster_id: int, vmid: int, limit: int = 10) -> list[dict]:
    return db.query("SELECT * FROM vm_restores WHERE cluster_id = ? AND (vmid = ? OR new_vmid = ?) ORDER BY id DESC "
                    "LIMIT ?", (cluster_id, vmid, vmid, limit))


def get(db: Database, rid: int) -> dict | None:
    return db.one("SELECT * FROM vm_restores WHERE id = ?", (rid,))


def validate(vm: dict, data: dict) -> dict:
    """Formular/API prüfen -> Optionen. ValueError mit verständlichem Text."""
    mode = str(data.get("mode") or "new")
    if mode not in MODES:
        raise ValueError("Art: new (als neue VM) oder replace (bestehende VM ersetzen)")
    if vm.get("template"):
        raise ValueError("Templates werden nicht wiederhergestellt")
    volid = str(data.get("volid") or "")
    known = {b.get("volid") for b in vm.get("backups") or []}
    if volid not in known:
        raise ValueError("Backup nicht gefunden – Liste der VM aktualisieren (VMs → Jetzt abgleichen)")
    storage = str(data.get("storage") or "").strip()
    if storage and not STORAGE_RE.match(storage):
        raise ValueError("Ziel-Storage: Name wie in Proxmox (z. B. local-lvm)")
    truthy = lambda k, d: str(data.get(k, d)).lower() not in ("", "0", "false", "no", "off", "none")  # noqa: E731
    opts = {"mode": mode, "volid": volid, "storage": storage, "start": truthy("start", mode == "replace"),
            "network": truthy("network", mode == "replace"), "backup_first": truthy("backup_first", True)}
    if mode == "replace":
        if str(data.get("confirm_name") or "").strip() != (vm.get("name") or str(vm["vmid"])):
            raise ValueError("Zum Bestätigen den Namen der VM genau eintragen – die VM wird überschrieben")
    else:
        name = str(data.get("name") or "").strip() or f"{vm.get('name') or vm['vmid']}-restore"
        if not re.match(r"^[A-Za-z0-9][A-Za-z0-9.-]{0,62}$", name):
            raise ValueError("Name der neuen VM: Buchstaben, Ziffern, Punkt und Bindestrich")
        opts["name"] = name
    return opts


def start(db: Database, vm: dict, opts: dict, user: str, client=None, background: bool = True) -> int:
    """Wiederherstellung anlegen und (im Hintergrund) ausführen. -> ID"""
    key = (vm["cluster_id"], vm["vmid"])
    with _lock:
        if key in _running:
            raise ValueError("Für diese VM läuft schon eine Wiederherstellung")
        _running.add(key)
    rid = int(db.execute(
        "INSERT INTO vm_restores(cluster_id, vmid, name, volid, mode, status, message, log, started_at, created_by) "
        "VALUES(?, ?, ?, ?, ?, 'running', '', '', ?, ?)",
        (vm["cluster_id"], vm["vmid"], vm.get("name") or "", opts["volid"], opts["mode"], now(), user)).lastrowid)
    from . import tasks
    tid = tasks.start(db, "vm_restore", f"VM {vm['vmid']} {vm.get('name') or ''}: {MODES.get(opts['mode'], opts['mode'])}"
                      .replace("  ", " "), user, f"{vm.get('cluster') or vm['cluster_id']}/{vm['vmid']}",
                      f"/vms/{vm['cluster_id']}/{vm['vmid']}#wiederherstellen", {"volid": opts["volid"]})
    db.execute("UPDATE vm_restores SET task_id = ? WHERE id = ?", (tid, rid))

    def go():
        try:
            run(db, rid, vm, opts, client)
        finally:
            _task_done(db, rid)
            proxmox.release_vmids(("restore", rid))
            with _lock:
                _running.discard(key)
    if background:
        threading.Thread(target=go, name=f"restore-{rid}", daemon=True).start()
    else:
        go()
    return rid


def _step(db: Database, rid: int, text: str) -> None:
    row = get(db, rid) or {}
    db.execute("UPDATE vm_restores SET log = ? WHERE id = ?",
               (((row.get("log") or "") + usertz.stamp() + text + "\n")[-8000:], rid))
    from . import tasks
    tasks.log_line(db, row.get("task_id"), text)


def _task_done(db: Database, rid: int) -> None:
    """Ergebnis der Wiederherstellung in die Server-Aufgabe übernehmen."""
    from . import tasks
    row = get(db, rid) or {}
    if row.get("task_id"):
        tasks.finish(db, row["task_id"], row.get("status") == "ok", row.get("message") or "",
                     None if row.get("status") in ("ok", "failed") else "cancelled")


def run(db: Database, rid: int, vm: dict, opts: dict, client=None) -> None:
    kind = vm.get("kind") or "qemu"
    try:
        cluster = proxmox.get_cluster(db, vm["cluster_id"])
        if not cluster:
            raise proxmox.ProxmoxError("Proxmox-Umgebung der VM existiert nicht mehr")
        client = client or proxmox.ProxmoxClient(cluster, timeout=60)
        proxmox.locate(db, vm, client)
        node, vmid = vm["node"], int(vm["vmid"])
        if opts["mode"] == "replace":
            status = (client.request("GET", f"/nodes/{quote(node)}/{kind}/{vmid}/status/current") or {}).get("status")
            was_running = status == "running"
            if opts["backup_first"]:
                _step(db, rid, "Sichere den aktuellen Stand (Sicherheitsnetz) …")
                st = safety.backup_vm(db, vm, f"syschecker: vor Wiederherstellung von {opts['volid']}", client)
                _step(db, rid, f"Aktueller Stand gesichert auf {st}")
            if was_running:
                _step(db, rid, "Fahre die VM herunter …")
                _shutdown(client, node, vmid, kind)
            _step(db, rid, f"Spiele {opts['volid']} zurück (überschreibt VM {vmid}) …")
            client.wait_task(node, client.request("POST", f"/nodes/{quote(node)}/{kind}",
                                                  _restore_data(kind, vmid, opts, force=True)), timeout=6 * 3600)
            target = vmid
            if was_running or opts["start"]:
                _step(db, rid, "Starte die VM …")
                proxmox.start_vm(client, node, vmid, lambda m: _step(db, rid, m), kind)
        else:
            target = proxmox.allocate_vmid(client, vm["cluster_id"], ("restore", rid))
            db.execute("UPDATE vm_restores SET new_vmid = ? WHERE id = ?", (target, rid))
            _step(db, rid, f"Spiele {opts['volid']} als neue VM {target} zurück …")
            client.wait_task(node, client.request("POST", f"/nodes/{quote(node)}/{kind}",
                                                  _restore_data(kind, target, opts, force=False)), timeout=6 * 3600)
            cfg = client.vm_config(node, target, kind)
            change = {("hostname" if kind == "lxc" else "name"): opts["name"], "onboot": 0,
                      "description": f"syschecker: wiederhergestellt aus {opts['volid']} (VM {vmid})"}
            if kind == "qemu":
                smbios = str(cfg.get("smbios1") or "")
                if smbios:                      # neue Hardware-UUID: keine Verwechslung mit der Original-VM
                    new_uuid = f"uuid={uuid.uuid4()}"
                    change["smbios1"] = re.sub(r"uuid=[0-9A-Fa-f-]+", new_uuid, smbios) if "uuid=" in smbios \
                        else f"{smbios},{new_uuid}"
            if not opts["network"]:
                for key, value in cfg.items():
                    if NET_RE.match(key) and "link_down=1" not in str(value):
                        change[key] = f"{value},link_down=1"
                _step(db, rid, "Netzwerkkarten getrennt (keine doppelte IP im Netz)")
            client.request("PUT" if kind == "lxc" else "POST", f"/nodes/{quote(node)}/{kind}/{target}/config", change)
            if opts["start"]:
                _step(db, rid, "Starte die neue VM …")
                proxmox.start_vm(client, node, target, lambda m: _step(db, rid, m), kind)
        msg = (f"VM {target} wiederhergestellt aus {opts['volid']}" if opts["mode"] == "replace"
               else f"Neue VM {target} „{opts['name']}“ aus {opts['volid']}")
        _step(db, rid, "Fertig.")
        db.execute("UPDATE vm_restores SET status = 'ok', message = ?, finished_at = ? WHERE id = ?", (msg, now(), rid))
        if notifier:
            notifier.emit("vm_restored", f"{vm.get('name') or vmid}: {msg}")
    except (proxmox.ProxmoxError, OSError, ValueError) as e:
        _step(db, rid, f"Fehler: {e}")
        db.execute("UPDATE vm_restores SET status = 'failed', message = ?, finished_at = ? WHERE id = ?",
                   (str(e)[:500], now(), rid))
        if notifier:
            notifier.emit("vm_restore_failed", f"{vm.get('name') or vm['vmid']}: Wiederherstellung fehlgeschlagen", str(e))
    except Exception as e:  # noqa: BLE001 – nie im Status „läuft“ hängen bleiben
        log.exception("Wiederherstellung %s", rid)
        db.execute("UPDATE vm_restores SET status = 'failed', message = ?, finished_at = ? WHERE id = ?",
                   (f"Unerwarteter Fehler: {e}"[:500], now(), rid))


def _restore_data(kind: str, vmid: int, opts: dict, force: bool) -> dict:
    data = {"vmid": vmid, "unique": 0 if force else 1}
    if kind == "lxc":
        data.update(ostemplate=opts["volid"], restore=1)
    else:
        data["archive"] = opts["volid"]
    if force:
        data["force"] = 1
    if opts.get("storage"):
        data["storage"] = opts["storage"]
    return data


def _shutdown(client, node: str, vmid: int, kind: str) -> None:
    """Sauber herunterfahren; reagiert das Gastsystem nicht, hart stoppen (überschrieben wird sie ohnehin)."""
    try:
        client.wait_task(node, client.vm_action(node, vmid, "shutdown", kind), timeout=SHUTDOWN_WAIT)
    except proxmox.ProxmoxError:
        pass
    status = (client.request("GET", f"/nodes/{quote(node)}/{kind}/{vmid}/status/current") or {}).get("status")
    if status == "running":
        client.wait_task(node, client.vm_action(node, vmid, "stop", kind), timeout=120)
