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

from . import backuptargets, dates, proxmox
from .db import Database, now
from .plural import count as pl_count

log = logging.getLogger("syschecker.restoretest")
MARK = "syschecker-restoretest"
STORAGE_RE = re.compile(r"^[A-Za-z][A-Za-z0-9._-]{0,63}$")
NET_RE = re.compile(r"^net\d+$")
notifier = None                         # wird in main.py gesetzt
RAM_RESERVE = 2 * 1024 ** 3           # bleibt auf dem Node mindestens frei (sonst 5 % des Arbeitsspeichers)
_sleep = time.sleep                     # in Tests ersetzbar


def last_tests(db: Database) -> dict:
    """{(cluster_id, vmid): letzter Test}"""
    rows = db.query("SELECT t.* FROM vm_restore_tests t JOIN (SELECT cluster_id, vmid, MAX(id) AS id "
                    "FROM vm_restore_tests GROUP BY cluster_id, vmid) m ON m.id = t.id")
    return {(r["cluster_id"], r["vmid"]): r for r in rows}


def with_backup(db: Database, p: dict, vms: list[dict]) -> tuple[list[dict], list[dict]]:
    """Nur VMs, von denen es an der Quelle des Tests eine Sicherung gibt (externes Ziel: laut dessen Liste;
    sonst: Backups auf dem Proxmox laut letztem Abgleich). -> (mit Sicherung, ohne)"""
    import json
    if p.get("restore_source"):
        inv = backuptargets.inventory(db, p["restore_source"])
        if not inv:                    # Liste noch nie geholt: nicht raten – der Test meldet es je VM
            return vms, []
        have = {i.get("vmid") for i in inv.get("items") or []}
        test = lambda v: int(v["vmid"]) in have  # noqa: E731
    else:
        test = lambda v: bool(json.loads(v.get("backups_json") or "[]"))  # noqa: E731
    return [v for v in vms if test(v)], [v for v in vms if not test(v)]


def pick(db: Database, p: dict, skipped: list | None = None) -> list[dict]:
    """VMs dieses Laufs: nur qemu-VMs aus der Auswahl mit Sicherung an der Quelle, die am längsten nicht getestet
    wurden zuerst. ``skipped`` bekommt die VMs ohne Sicherung (fürs Protokoll)."""
    from .vmpolicy import vms_for
    last = last_tests(db)
    vms, without = with_backup(db, p, [v for v in vms_for(db, p["target"]) if (v.get("kind") or "qemu") == "qemu"])
    if skipped is not None:
        skipped.extend(without)
    vms.sort(key=lambda v: ((last.get((v["cluster_id"], v["vmid"])) or {}).get("ts") or 0, v["cluster_id"], v["vmid"]))
    count = int(p["restore_count"]) if p.get("restore_count") is not None else 1
    return vms if count <= 0 else vms[:count]          # 0 = alle in diesem Lauf, sonst reihum die ältesten


def _gb(n) -> str:
    try:
        n = float(n or 0)
    except (TypeError, ValueError):
        return "?"
    return f"{n / 1024 ** 3:.1f} GB" if n >= 1024 ** 3 else f"{n / 1024 ** 2:.0f} MB"


def _dur(seconds: float) -> str:
    s = int(seconds)
    return f"{s} s" if s < 60 else f"{s // 60} min {s % 60:02d} s" if s < 3600 else f"{s // 3600} h {s % 3600 // 60:02d} min"


def _nolog(_msg: str) -> None:
    pass


def _hardware(cfg: dict) -> str:
    """Kurzfassung der VM-Hardware aus der Konfiguration: Kerne, RAM, Platten."""
    disks = [f"{k} {m.group(1)}" for k, v in sorted(cfg.items())
             if re.match(r"^(scsi|virtio|sata|ide)\d+$", k) and "media=cdrom" not in str(v)
             for m in [re.search(r"size=(\d+[KMGT]?)", str(v))] if m]
    cores = int(cfg.get("cores") or 1) * int(cfg.get("sockets") or 1)
    parts = [f"{pl_count(cores, 'Kern|Kerne')}", f"{int(cfg.get('memory') or 0) / 1024:.0f} GB RAM" if cfg.get("memory") else ""]
    return ", ".join(x for x in parts + ([("Platten: " + ", ".join(disks))] if disks else []) if x)


def _guest_details(client, node: str, vmid: int) -> list[str]:
    """Was das Gastsystem selbst meldet (nur lesend, über den QEMU-Guest-Agent der Test-VM)."""
    lines = []
    try:
        info = (client.request("GET", f"/nodes/{quote(node)}/qemu/{int(vmid)}/agent/get-osinfo") or {}).get("result") or {}
        if info.get("pretty-name") or info.get("name"):
            lines.append(f"Gastsystem meldet: {info.get('pretty-name') or info.get('name')}"
                         + (f" (Kernel {info['kernel-release']})" if info.get("kernel-release") else ""))
    except proxmox.ProxmoxError:
        pass
    try:
        fs = (client.request("GET", f"/nodes/{quote(node)}/qemu/{int(vmid)}/agent/get-fsinfo") or {}).get("result") or []
        mounts = [f"{f.get('mountpoint')} ({f.get('type')}, {_gb(f.get('used-bytes'))} von {_gb(f.get('total-bytes'))})"
                  for f in fs if isinstance(f, dict) and f.get("mountpoint") and f.get("total-bytes")
                  and f.get("type") not in ("tmpfs", "devtmpfs", "squashfs", "overlay")][:6]
        if mounts:
            lines.append("Dateisysteme eingehängt und lesbar: " + ", ".join(mounts))
    except proxmox.ProxmoxError:
        pass
    return lines


def _agent_enabled(cfg: dict) -> bool:
    return bool(re.match(r"^(1|enabled=1)\b", str(cfg.get("agent") or "")))


def _status(client, node: str, vmid: int) -> str:
    return str((client.request("GET", f"/nodes/{quote(node)}/qemu/{int(vmid)}/status/current") or {}).get("status"))


def _memory(cfg: dict, vm: dict) -> int:
    """Arbeitsspeicher der Test-VM in Byte (neuere Proxmox-Versionen schreiben „current=8192“)."""
    m = re.search(r"\d+", str(cfg.get("memory") or ""))
    return int(m.group()) * 1024 ** 2 if m else int(vm.get("maxmem") or 0)


def node_memory(client, node: str) -> tuple[int, int, int]:
    """Arbeitsspeicher eines Nodes in Byte: gesamt, frei, Reserve (bleibt immer frei). Unbekannt = (0, 0, 0)."""
    mem = (client.request("GET", f"/nodes/{quote(node)}/status") or {}).get("memory") or {}
    if not mem.get("total"):
        return 0, 0, 0
    total = int(mem["total"])
    free = int(mem["available"]) if mem.get("available") else total - int(mem.get("used") or 0)
    return total, max(0, free), max(RAM_RESERVE, total // 20)


def _memory_short(client, node: str, need: int) -> str:
    """Fehlertext, wenn der Node für die Test-VM zu wenig Arbeitsspeicher hat – sonst ''. Ohne diese Prüfung könnte der
    Kernel des Nodes eine laufende VM beenden, um Platz zu schaffen (OOM-Killer). Es zählt, was gerade frei ist, und
    was die laufenden VMs zusammen nutzen dürfen: Bei einem überbuchten Node kann der freie Teil jederzeit weg sein."""
    try:
        total, free, reserve = node_memory(client, node)
    except proxmox.ProxmoxError as e:
        return f"nicht gestartet: freier Arbeitsspeicher von {node} ist nicht lesbar ({e})"
    try:
        assigned = sum(int(r.get("maxmem") or 0) for r in client.request("GET", "/cluster/resources?type=vm") or []
                       if r.get("node") == node and r.get("status") == "running")
    except proxmox.ProxmoxError as e:
        return f"nicht gestartet: Arbeitsspeicher der laufenden VMs auf {node} ist nicht lesbar ({e})"
    if not total or not need:
        return ""
    if assigned + need > total:
        return (f"nicht gestartet: {node} hat {_gb(total)} Arbeitsspeicher, die laufenden VMs dürfen zusammen schon "
                f"{_gb(assigned)} nutzen, die Test-VM bräuchte noch {_gb(need)} – sonst könnten laufende VMs beendet werden")
    if free >= need + reserve:
        return ""
    return (f"nicht gestartet: Die Test-VM braucht {_gb(need)} Arbeitsspeicher, auf {node} sind {_gb(free)} frei "
            f"(davon bleiben {_gb(reserve)} Reserve) – sonst könnten laufende VMs beendet werden")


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


def test_vm(client, vm: dict, p: dict, backup: dict | None = None, log=_nolog, db: Database | None = None) -> dict:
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
    if not backup:
        log(f"VM {vmid}: neuestes Backup {b['volid']} vom "
            f"{time.strftime('%d.%m.%Y %H:%M', time.localtime(b['time'])) if b.get('time') else '?'}"
            + (f", {_gb(b['size'])}" if b.get("size") else ""))
    short = _memory_short(client, node, int(vm.get("maxmem") or 0))
    if short:                                             # vor dem Zurückspielen – sonst wäre die Arbeit umsonst
        out["message"] = short
        log(f"VM {vmid}: {short}")
        return out
    owner = ("restoretest", vm.get("cluster_id"), vmid)
    # Test-VMs bekommen eine Nummer weit oben (900–999), abseits der echten VMs; belegte werden übersprungen
    newid = proxmox.allocate_vmid(client, vm.get("cluster_id"), owner, prefer=TEST_VMIDS)
    if not TEST_VMIDS[0] <= newid <= TEST_VMIDS[1]:
        log(f"VM {vmid}: Nummern {TEST_VMIDS[0]}–{TEST_VMIDS[1]} alle belegt – Test-VM bekommt die nächste freie ({newid})")
    out["test_vmid"] = newid
    data = {"vmid": newid, "archive": b["volid"], "unique": 1}
    if p.get("restore_storage"):
        data["storage"] = p["restore_storage"]
    from . import recovery
    item_id = recovery.remember(db, "test_vm", cluster_id=vm.get("cluster_id"), node=node, vmid=newid,
                                source_vmid=vmid, source_name=str(vm.get("name") or ""))
    log(f"VM {vmid}: zurückspielen als neue Test-VM {newid} auf {node}"
        + (f", Storage {p['restore_storage']}" if p.get("restore_storage") else "")
        + " (eigene Nummer, neue MAC-Adressen – das Original bleibt unberührt)")
    t0 = time.time()
    client.wait_task(node, client.request("POST", f"/nodes/{quote(node)}/qemu", data), timeout=6 * 3600)
    restored = time.time()
    rate = (f", {float(b['size']) / 1024 ** 2 / max(1.0, restored - t0):.0f} MB/s") if b.get("size") else ""
    log(f"VM {vmid}: zurückgespielt in {_dur(restored - t0)}{rate}")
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
        nets = [k for k in cfg if NET_RE.match(k)]
        log(f"VM {vmid}: Test-VM {newid} abgesichert – Netzwerk getrennt ({', '.join(sorted(nets)) or 'keine Karte'}), "
            "neue Hardware-UUID, kein Autostart, Tag „" + MARK + "“")
        hw = _hardware(cfg)
        if hw:
            log(f"VM {vmid}: Hardware wie im Backup – {hw}")
        short = _memory_short(client, node, _memory(cfg, vm))    # Zurückspielen kann Stunden dauern: noch einmal prüfen
        if short:
            raise proxmox.ProxmoxError(short)
        proxmox.start_vm(client, node, newid)
        agent = _agent_enabled(cfg)
        wait = int(p.get("restore_timeout") or 300)
        log(f"VM {vmid}: Test-VM {newid} gestartet – Prüfung: "
            + (f"antwortet der QEMU-Guest-Agent im Gastsystem (höchstens {wait} s)?" if agent
               else f"läuft sie {wait} s stabil? (kein QEMU-Guest-Agent – das Gastsystem selbst ist nicht prüfbar)"))
        deadline = time.time() + wait
        while True:
            try:
                state = _status(client, node, newid)
            except proxmox.ProxmoxError as e:     # kurz nicht erreichbar: weiter warten, die Frist gilt trotzdem
                if not str(e).startswith("Proxmox nicht erreichbar") or time.time() >= deadline:
                    raise
                log(f"VM {vmid}: Proxmox kurz nicht erreichbar – versuche es weiter ({e})")
                _sleep(5)
                continue
            if state != "running":
                out["message"] = "Test-VM läuft nicht mehr (beim Start abgestürzt?)"
                break
            if agent and _agent_ping(client, node, newid):
                out["ok"] = True
                out["message"] = f"Gastsystem antwortet nach {time.time() - restored:.0f} s (QEMU-Guest-Agent)"
                log(f"VM {vmid}: Gastsystem antwortet nach {_dur(time.time() - restored)} (Ping des QEMU-Guest-Agents)")
                for line in _guest_details(client, node, newid):
                    log(f"VM {vmid}: {line}")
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
        log(f"VM {vmid}: " + (f"Aufräumen: {err}" if err else f"Test-VM {newid} gestoppt und gelöscht"))
        gone = recovery.vm_gone(client, node, newid)
        if gone:
            recovery.forget(db, item_id)
            log(f"VM {vmid}: nachgeprüft – Test-VM {newid} gibt es nicht mehr, keine Reste")
        elif not err:
            err = f"Test-VM {newid} ist nach dem Löschen noch da – syschecker versucht es später erneut"
            log(f"VM {vmid}: WARNUNG – {err}")
        if err:
            out["ok"] = False
            out["message"] = (out["message"] + "; " if out["message"] else "") + err
        # klarstellen, was gestartet wurde: eine Kopie mit eigener Nummer ohne Netz – nie das Original
        out["message"] = (f"Test-VM {newid} (Kopie ohne Netz, Original {vmid} unberührt"
                          + ("" if err else ", danach gelöscht") + "): " + out["message"])
    out["duration"] = int(time.time() - started)
    return out


TEST_VMIDS = (900, 999)                # Nummernbereich der Test-VMs (erste freie), weit weg von den echten VMs
FETCH_MIN_AGENT = "0.11.23"            # kennt pve_restore_fetch
FETCH_RAW_MIN_AGENT = "0.11.30"        # setzt Rohabbilder wieder zu einer .vma-Datei zusammen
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


def _fetch_error(lines: list[str], status: str) -> str:
    """Fehler des Holens als ein Satz. Restic-Sperre (Agent vor 0.11.32 liefert restics mehrzeilige Meldung, deren
    letzte Zeile nur „the `unlock` command can be used …“ ist): wer sperrt seit wann und was zu tun ist."""
    text = "\n".join(lines)
    if "repository is already locked" in text or "unable to create lock" in text:
        who = re.search(r"locked (exclusively )?by PID (\d+) on (\S+)", text)
        since = re.search(r"lock was created at ([0-9-]+ [0-9:]+)[^(]*\(([^)]*?) ago\)", text)
        if who and since:
            pid, host, at, age = who.group(2), who.group(3), dates.in_text(since.group(1)), since.group(2)
            return (f"das Restic-Repository am Ziel ist gesperrt (von PID {pid} auf {host}, seit {at}, vor {age}) – "
                    "meist läuft gerade das Aufräumen oder Prüfen der Sicherung; der nächste Test versucht es erneut. "
                    "Ab Agent 0.11.32 wartet der Node bis zu 45 Minuten auf die Freigabe")
        return ("das Restic-Repository am Ziel ist gesperrt – meist läuft gerade das Aufräumen oder Prüfen der "
                "Sicherung; der nächste Test versucht es erneut. Ab Agent 0.11.32 wartet der Node bis zu 45 Minuten "
                "auf die Freigabe")
    return dates.in_text(lines[-1]) if lines else status or "?"


def _wait_job(db: Database, jid: int, timeout: float = FETCH_WAIT) -> dict:
    deadline = time.time() + timeout
    from . import tasks
    while True:
        job = db.get_job(jid) or {}
        if job.get("status") in ("success", "failed", "cancelled"):
            return job
        if tasks.stop_requested():             # „Abbrechen“: auch den Auftrag an den Node beenden
            db.cancel_job(jid, running=True, by="Abbruch des Wiederherstellungstests")
            return dict(db.get_job(jid) or job, status="cancelled")
        if time.time() >= deadline:
            return dict(job, status="failed", output=(job.get("output") or "") + "\nZeitüberschreitung")
        _sleep(10)


def test_vm_external(db: Database, client, vm: dict, p: dict, t: dict, log=_nolog) -> dict:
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
    from . import signing
    raw = bool(item.get("raw")) or str(item.get("name") or "").endswith(".raw")
    host, node = _fetch_host(db, client, vm, t)
    if raw and signing.version_tuple(host.get("agent_version") or "0") < signing.version_tuple(FETCH_RAW_MIN_AGENT):
        out["message"] = (f"der neueste Stand am Ziel „{t['name']}“ besteht aus Rohabbildern – der Agent auf "
                          f"{host['hostname']} ({host.get('agent_version') or '?'}) kann sie erst ab "
                          f"{FETCH_RAW_MIN_AGENT} zusammensetzen („Nur den Agent aktualisieren“)")
        out["duration"] = int(time.time() - started)
        return out
    short = _memory_short(client, node, int(vm.get("maxmem") or 0))
    if short:                                             # gar nicht erst Gigabytes vom Ziel holen
        out["message"] = short
        log(f"VM {vmid}: {short}")
        return out
    storage = t["cfg"]["via_storage"]
    log(f"VM {vmid}: neuester Stand am Ziel „{t['name']}“: {item.get('name') or item.get('id')}"
        + (f" vom {time.strftime('%d.%m.%Y %H:%M', time.localtime(item['ts']))}" if item.get("ts") else "")
        + (f", {_gb(item['size'])}" if item.get("size") else ""))
    log(f"VM {vmid}: hole den Stand auf den Node {node} (Storage {storage}) …")
    t0 = time.time()
    from . import recovery
    jid = db.create_job(host["id"], "pve_restore_fetch",
                        {"target_id": t["id"], "storage": storage,
                         "min_agent": FETCH_RAW_MIN_AGENT if raw else FETCH_MIN_AGENT,
                         "item": {k: item.get(k) for k in ("id", "name", "path", "size", "kind", "vmid", "raw")}},
                        created_by=f"Wiederherstellungstest „{p.get('name') or ''}“", immediate=True, explicit=True)
    file_id = recovery.remember(db, "fetched_file", cluster_id=vm.get("cluster_id"), node=node, storage=storage,
                                job_id=jid, source_vmid=vmid)
    job = _wait_job(db, jid)
    lines = [x for x in (job.get("output") or "").splitlines() if x.strip()]
    got = next((x.split(FETCH_OK, 1)[1].split() for x in lines if FETCH_OK in x), None)
    if job.get("status") != "success" or not got:
        out["message"] = (f"Holen vom Ziel „{t['name']}“ auf {node} fehlgeschlagen (Job #{jid}): "
                          + _fetch_error(lines, job.get("status") or ""))[:600]
        out["duration"] = int(time.time() - started)
        return out
    volid = f"{storage}:backup/{got[0]}"
    fetched_line = next(x for x in lines if FETCH_OK in x)
    if "lag schon in der Zwischenablage" in fetched_line:
        # Agent vor 0.11.29: hat die lokale Kopie genommen statt vom Ziel zu holen – nicht als Test des Ziels werten
        # und die Datei NICHT löschen (sie ist die echte lokale Sicherung)
        recovery.forget(db, file_id)
        out["message"] = (f"nicht vom Ziel „{t['name']}“ geholt: auf {node} lag die Sicherung schon lokal "
                          f"({volid}) und der Agent (vor 0.11.29) hat sie genommen – den Agent auf dem Node "
                          "aktualisieren („Nur den Agent aktualisieren“), dann wird wirklich vom Ziel geholt. "
                          "Die lokale Datei bleibt unangetastet.")
        log(f"VM {vmid}: {out['message']}")
        out["duration"] = int(time.time() - started)
        return out
    recovery.note_volid(db, file_id, volid)
    size = int(got[1]) if len(got) > 1 and got[1].isdigit() else item.get("size") or 0
    took = time.time() - t0
    log(f"VM {vmid}: geholt in {_dur(took)} (Job #{jid})"
        + (f" – {_gb(size)}, {float(size) / 1024 ** 2 / max(1.0, took):.0f} MB/s" if size else ""))
    res = test_vm(client, dict(vm, node=node), p, backup={"volid": volid, "time": item.get("ts"), "size": size},
                  log=log, db=db)
    err = recovery.delete_volume(client, node, storage, volid)
    if err:
        res["message"] += f" (geholte Datei {volid} nicht gelöscht: {err} – syschecker versucht es später erneut)"
        log(f"VM {vmid}: WARNUNG – geholte Datei {volid} nicht gelöscht: {err}")
    else:
        recovery.forget(db, file_id)
        log(f"VM {vmid}: geholte Datei {volid} gelöscht – nachgeprüft, liegt nicht mehr auf {storage}")
    res["message"] = f"von „{t['name']}“ über {node}: " + res["message"]
    res["duration"] = int(time.time() - started)
    return res


def run(db: Database, p: dict, client_for, log=_nolog) -> tuple[int, int]:
    """Plan „Wiederherstellungstest“ einmal ausführen (blockierend). -> (erfolgreich, fehlgeschlagen)"""
    from .vmpolicy import _record
    ok = bad = 0
    failed = []
    skipped: list = []
    chosen = pick(db, p, skipped)
    if skipped:
        log(f"{pl_count(len(skipped), 'VM|VMs')} ohne Sicherung an der Quelle übersprungen: "
            + ", ".join(f"{v['vmid']} {v.get('name') or ''}".strip() for v in skipped[:20])
            + (" …" if len(skipped) > 20 else ""))
    if not chosen:
        log("Keine VM mit Sicherung an der Quelle – nichts zu testen")
    else:
        total = len(pick(db, dict(p, restore_count=0)))
        log((("Getestet wird die eine gesicherte VM der Auswahl: " if len(chosen) == 1 else f"Getestet werden alle {len(chosen)} gesicherten VMs der Auswahl: ") if len(chosen) == total else
             (f"Getestet wird 1 von {total} gesicherten VMs – reihum die, deren letzter Test am längsten her ist "
              "(Einstellung „VMs je Lauf“): " if len(chosen) == 1 else
              f"Getestet werden {len(chosen)} von {total} gesicherten VMs – reihum die, deren letzter Test am "
              "längsten her ist (Einstellung „VMs je Lauf“): "))
            + ", ".join(f"{v['vmid']} {v.get('name') or ''}".strip() for v in chosen))
    from . import tasks
    for vm in chosen:
        if tasks.stop_requested():
            log("Abgebrochen – weitere VMs werden nicht getestet")
            break
        label = f"{vm['name'] or vm['vmid']} ({vm['cluster']})"
        try:
            client = client_for(vm)
            located = proxmox.locate(db, vm, client)
            source = backuptargets.get(db, p.get("restore_source")) if p.get("restore_source") else None
            if p.get("restore_source") and not source:
                raise ValueError("Quelle des Tests (Sicherungsziel) gibt es nicht mehr")
            log(f"VM {vm['vmid']} {vm['name'] or ''}: Test beginnt"
                + (f" – Quelle: externes Ziel „{source['name']}“" if source else " – Quelle: Backups auf dem Proxmox"))
            res = test_vm_external(db, client, located, p, source, log=log) if source \
                else test_vm(client, located, p, log=log, db=db)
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
        notifier.emit("restore_test_failed", f"Wiederherstellungstest fehlgeschlagen: {pl_count(len(failed), 'VM|VMs')}",
                      "\n    ".join(failed) + "\n    Details: Proxmox → Sicherung")
    db.execute("DELETE FROM vm_restore_tests WHERE ts < ?", (now() - 400 * 86400,))
    return ok, bad
