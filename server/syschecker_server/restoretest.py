"""Wiederherstellungstest für VM-Backups: das neueste Backup als Test-VM zurückspielen, starten, prüfen, löschen.

Läuft als eigene Art von VM-Sicherungsplan („Wiederherstellungstest“), also mit Uhrzeit, Wochentagen und
VM-Auswahl wie die anderen Pläne. Je Lauf werden die N VMs geprüft, deren letzter Test am längsten her ist
(rollierend, so kommt jede VM der Reihe nach dran). Ablauf je VM, nur über die Proxmox-API:

1. neuestes Backup der VM suchen (alle Backup-Storages des Nodes, auch PBS)
2. als neue VM mit freier ID zurückspielen (``qmrestore`` über die API, ``unique=1`` = neue MAC-Adressen),
   optional auf einen eigenen Test-Storage
3. alle Netzwerkkarten **trennen** (``link_down=1``), neue Hardware-UUID, kein Autostart, Tag
   ``syschecker-restoretest`` – die Test-VM sieht das Netz nie, Original und Test-VM kommen sich nicht in die Quere
4. starten und warten: mit QEMU-Guest-Agent, bis das Gastsystem antwortet (Ping des Agents); ohne Agent, bis
   die VM die Wartezeit über läuft (dann ist nur der Start geprüft)
5. stoppen und löschen (nur eine VM mit dem Test-Tag, nie das Original)

Das Original wird nicht angefasst – das gilt auch für fremde VMs: es ist reiner Proxmox-Teil.
Fehlschläge lösen die Meldung „Wiederherstellungstest fehlgeschlagen“ aus.
"""

from __future__ import annotations

import logging
import re
import time
import uuid
from urllib.parse import quote

from . import backuptargets, proxmox
from .db import Database, now

log = logging.getLogger("syschecker.restoretest")
MARK = "syschecker-restoretest"
STORAGE_RE = re.compile(r"^[A-Za-z][A-Za-z0-9._-]{0,63}$")
NET_RE = re.compile(r"^net\d+$")
notifier = None                         # wird in main.py gesetzt
_sleep = time.sleep                     # in Tests ersetzbar


def last_tests(db: Database) -> dict:
    """{(cluster_id, vmid): letzter Test}"""
    rows = db.query("SELECT t.* FROM vm_restore_tests t JOIN (SELECT cluster_id, vmid, MAX(id) AS id "
                    "FROM vm_restore_tests GROUP BY cluster_id, vmid) m ON m.id = t.id")
    return {(r["cluster_id"], r["vmid"]): r for r in rows}


def pick(db: Database, p: dict) -> list[dict]:
    """VMs dieses Laufs: nur qemu-VMs aus der Auswahl, die am längsten nicht getestet wurden zuerst."""
    from .vmpolicy import vms_for
    last = last_tests(db)
    vms = [v for v in vms_for(db, p["target"]) if (v.get("kind") or "qemu") == "qemu"]
    vms.sort(key=lambda v: ((last.get((v["cluster_id"], v["vmid"])) or {}).get("ts") or 0, v["cluster_id"], v["vmid"]))
    return vms[:max(1, int(p.get("restore_count") or 1))]


def _agent_enabled(cfg: dict) -> bool:
    return bool(re.match(r"^(1|enabled=1)\b", str(cfg.get("agent") or "")))


def _status(client, node: str, vmid: int) -> str:
    return str((client.request("GET", f"/nodes/{quote(node)}/qemu/{int(vmid)}/status/current") or {}).get("status"))


def _agent_ping(client, node: str, vmid: int) -> bool:
    try:
        client.request("POST", f"/nodes/{quote(node)}/qemu/{int(vmid)}/agent/ping", {})
        return True
    except proxmox.ProxmoxError:
        return False


def _cleanup(client, node: str, vmid: int) -> str:
    """Test-VM stoppen und löschen – nur wenn sie unseren Tag trägt. Liefert einen Fehlertext oder ''."""
    try:
        cfg = client.vm_config(node, vmid)
    except proxmox.ProxmoxError as e:
        return f"Test-VM {vmid} nicht lesbar ({e}) – bitte prüfen und von Hand löschen"
    if MARK not in str(cfg.get("tags") or ""):
        return f"VM {vmid} trägt nicht den Tag {MARK} – nicht gelöscht, bitte von Hand prüfen"
    try:
        if _status(client, node, vmid) == "running":
            client.wait_task(node, client.vm_action(node, vmid, "stop"), timeout=300)
        client.wait_task(node, client.vm_delete(node, vmid), timeout=1800)
    except proxmox.ProxmoxError as e:
        return f"Test-VM {vmid} konnte nicht gelöscht werden ({e}) – bitte von Hand löschen"
    return ""


def test_vm(client, vm: dict, p: dict, backup: dict | None = None) -> dict:
    """Eine VM prüfen. -> {ok, message, volid, backup_time, duration, test_vmid}. ``backup`` ({volid, time}):
    genau dieses Backup statt des neuesten (z. B. eben vom externen Ziel geholt)."""
    started = time.time()
    node, vmid = vm["node"], int(vm["vmid"])
    out = {"ok": False, "message": "", "volid": "", "backup_time": None, "duration": 0, "test_vmid": None}
    backups = [backup] if backup else [b for b in client.backups(node) if b["vmid"] == vmid]
    if not backups:
        out["message"] = "kein Backup gefunden"
        return out
    b = max(backups, key=lambda x: x["time"] or 0)
    out["volid"], out["backup_time"] = b["volid"], b["time"] or None
    owner = ("restoretest", vm.get("cluster_id"), vmid)
    newid = proxmox.allocate_vmid(client, vm.get("cluster_id"), owner)   # parallel entstehende VMs: keine doppelte ID
    out["test_vmid"] = newid
    data = {"vmid": newid, "archive": b["volid"], "unique": 1}
    if p.get("restore_storage"):
        data["storage"] = p["restore_storage"]
    client.wait_task(node, client.request("POST", f"/nodes/{quote(node)}/qemu", data), timeout=6 * 3600)
    restored = time.time()
    try:
        cfg = client.vm_config(node, newid)
        change = {"name": f"restoretest-{vmid}"[:60], "onboot": 0, "tags": MARK,
                  "description": f"syschecker: Wiederherstellungstest von VM {vmid} ({b['volid']}) – wird gelöscht"}
        for key, value in cfg.items():
            if NET_RE.match(key) and "link_down=1" not in str(value):
                change[key] = f"{value},link_down=1"
        smbios = str(cfg.get("smbios1") or "")
        if smbios:                     # neue Hardware-UUID: die Test-VM darf keinem Host zugeordnet werden
            new_uuid = f"uuid={uuid.uuid4()}"
            change["smbios1"] = re.sub(r"uuid=[0-9A-Fa-f-]+", new_uuid, smbios) if "uuid=" in smbios \
                else f"{smbios},{new_uuid}"
        client.request("POST", f"/nodes/{quote(node)}/qemu/{newid}/config", change)
        proxmox.start_vm(client, node, newid)
        agent = _agent_enabled(cfg)
        wait = int(p.get("restore_timeout") or 300)
        deadline = time.time() + wait
        while True:
            if _status(client, node, newid) != "running":
                out["message"] = "Test-VM läuft nicht mehr (beim Start abgestürzt?)"
                break
            if agent and _agent_ping(client, node, newid):
                out["ok"] = True
                out["message"] = f"Gastsystem antwortet nach {time.time() - restored:.0f} s (QEMU-Guest-Agent)"
                break
            if time.time() >= deadline:
                if agent:
                    out["message"] = f"QEMU-Guest-Agent antwortet nicht innerhalb von {wait} s – System startet nicht?"
                else:
                    out["ok"] = True
                    out["message"] = (f"läuft seit {wait} s – ohne QEMU-Guest-Agent ist nur der Start geprüft, "
                                      "nicht das Gastsystem")
                break
            _sleep(5)
    except proxmox.ProxmoxError as e:
        out["message"] = f"Fehler bei der Test-VM: {e}"
    finally:
        proxmox.release_vmids(owner)
        err = _cleanup(client, node, newid)
        if err:
            out["ok"] = False
            out["message"] = (out["message"] + "; " if out["message"] else "") + err
    out["duration"] = int(time.time() - started)
    return out


FETCH_MIN_AGENT = "0.11.23"            # kennt pve_restore_fetch
FETCH_WAIT = 6 * 3600 + 900            # so lange höchstens auf den Node warten
FETCH_OK = "syschecker-fetch: OK "


def _short(name: str) -> str:
    return (name or "").split(".", 1)[0].lower()


def _fetch_host(db: Database, client, vm: dict, t: dict) -> tuple[dict, str]:
    """Proxmox-Node mit Agent, auf dem das Ziel eingerichtet ist – bevorzugt der Node der VM. -> (Host, Node-Name)"""
    from . import pvenodes
    ready = {n["host_id"] for n in pvenodes.status(db, t) if n["state"] == "ok"}
    hosts = [h for h in pvenodes.nodes(db) if h["id"] in ready]
    if not hosts:
        if not pvenodes.nodes(db):
            raise ValueError(f"Kein Proxmox-Node mit syschecker-Agent – den Agent auf einem Node installieren "
                             f"(Bereitstellen → Maschinen aufnehmen, Befehl in der Shell des Nodes), danach "
                             f"„{t['name']}“ dort einrichten. Knopf „Beheben“ unter Proxmox → Sicherung (Pläne, "
                             "Ziele) → Wiederherstellungstests")
        raise ValueError(f"Kein Proxmox-Node mit syschecker-Agent, auf dem „{t['name']}“ eingerichtet ist – "
                         "Knopf „Beheben“ unter Proxmox → Sicherung (Pläne, Ziele) → Wiederherstellungstests "
                         "richtet es auf allen Nodes ein")
    cluster_nodes = {_short(n.get("node")): n.get("node") for n in client.request("GET", "/nodes") or []
                     if n.get("status", "online") == "online"}
    hosts = [h for h in hosts if _short(h["hostname"]) in cluster_nodes]
    if not hosts:
        raise ValueError("Kein passender Proxmox-Node dieser Umgebung hat das Ziel eingerichtet")
    hosts.sort(key=lambda h: _short(h["hostname"]) != _short(vm.get("node")))
    h = hosts[0]
    return h, cluster_nodes[_short(h["hostname"])]


def _wait_job(db: Database, jid: int, timeout: float = FETCH_WAIT) -> dict:
    deadline = time.time() + timeout
    while True:
        job = db.get_job(jid) or {}
        if job.get("status") in ("success", "failed", "cancelled"):
            return job
        if time.time() >= deadline:
            return dict(job, status="failed", output=(job.get("output") or "") + "\nZeitüberschreitung")
        _sleep(10)


def test_vm_external(db: Database, client, vm: dict, p: dict, t: dict) -> dict:
    """Neuesten Stand der VM vom externen Ziel auf einen Node holen (Agent), daraus testen, Datei wieder löschen."""
    from . import backuptargets
    vmid = int(vm["vmid"])
    out = {"ok": False, "message": "", "volid": "", "backup_time": None, "duration": 0, "test_vmid": None}
    started = time.time()
    items = [i for i in ((backuptargets.inventory(db, t["id"]) or {}).get("items") or []) if i.get("vmid") == vmid]
    if not items:
        out["message"] = f"am Ziel „{t['name']}“ liegt keine Sicherung dieser VM (Liste nach dem nächsten Lauf)"
        return out
    item = max(items, key=lambda i: i.get("ts") or 0)
    host, node = _fetch_host(db, client, vm, t)
    storage = t["cfg"]["via_storage"]
    jid = db.create_job(host["id"], "pve_restore_fetch",
                        {"target_id": t["id"], "storage": storage, "min_agent": FETCH_MIN_AGENT,
                         "item": {k: item.get(k) for k in ("id", "name", "path", "size", "kind", "vmid")}},
                        created_by=f"Wiederherstellungstest „{p.get('name') or ''}“", immediate=True, explicit=True)
    job = _wait_job(db, jid)
    lines = [x for x in (job.get("output") or "").splitlines() if x.strip()]
    got = next((x.split(FETCH_OK, 1)[1].split() for x in lines if FETCH_OK in x), None)
    if job.get("status") != "success" or not got:
        out["message"] = (f"Holen vom Ziel „{t['name']}“ auf {node} fehlgeschlagen (Job #{jid}): "
                          + (lines[-1] if lines else job.get("status") or "?"))[:480]
        out["duration"] = int(time.time() - started)
        return out
    volid = f"{storage}:backup/{got[0]}"
    res = test_vm(client, dict(vm, node=node), p, backup={"volid": volid, "time": item.get("ts")})
    try:                                   # geholte Datei wieder entfernen (sonst räumt Proxmox sie später weg)
        client.request("DELETE", f"/nodes/{quote(node)}/storage/{quote(storage)}/content/{quote(volid, safe='')}")
    except proxmox.ProxmoxError as e:
        res["message"] += f" (geholte Datei {volid} nicht gelöscht: {e})"
    res["message"] = f"von „{t['name']}“ über {node}: " + res["message"]
    res["duration"] = int(time.time() - started)
    return res


def run(db: Database, p: dict, client_for) -> tuple[int, int]:
    """Plan „Wiederherstellungstest“ einmal ausführen (blockierend). -> (erfolgreich, fehlgeschlagen)"""
    from .vmpolicy import _record
    ok = bad = 0
    failed = []
    for vm in pick(db, p):
        label = f"{vm['name'] or vm['vmid']} ({vm['cluster']})"
        try:
            client = client_for(vm)
            located = proxmox.locate(db, vm, client)
            source = backuptargets.get(db, p.get("restore_source")) if p.get("restore_source") else None
            if p.get("restore_source") and not source:
                raise ValueError("Quelle des Tests (Sicherungsziel) gibt es nicht mehr")
            res = test_vm_external(db, client, located, p, source) if source else test_vm(client, located, p)
        except (proxmox.ProxmoxError, OSError, ValueError) as e:
            res = {"ok": False, "message": f"Zurückspielen fehlgeschlagen: {e}", "volid": "", "backup_time": None,
                   "duration": 0, "test_vmid": None}
        db.execute("INSERT INTO vm_restore_tests(cluster_id, vmid, name, policy_id, ts, ok, volid, backup_time, "
                   "duration, message) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                   (vm["cluster_id"], vm["vmid"], vm["name"] or "", p["id"], now(), 1 if res["ok"] else 0,
                    res["volid"], res["backup_time"], res["duration"], res["message"][:500]))
        _record(db, p["id"], vm, res["ok"], ("Wiederherstellung ok: " if res["ok"] else "Wiederherstellung: ")
                + res["message"] + (f" · Backup {res['volid']}" if res["volid"] else ""))
        if res["ok"]:
            ok += 1
            if notifier:
                notifier.emit("restore_test_ok", f"Wiederherstellungstest ok: {label}", res["message"])
        else:
            bad += 1
            failed.append(f"{label}: {res['message']}")
    if failed and notifier:
        notifier.emit("restore_test_failed", f"Wiederherstellungstest fehlgeschlagen: {len(failed)} VM(s)",
                      "\n    ".join(failed) + "\n    Details: Proxmox → Sicherung")
    db.execute("DELETE FROM vm_restore_tests WHERE ts < ?", (now() - 400 * 86400,))
    return ok, bad
