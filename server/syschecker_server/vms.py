"""Proxmox-VM-Inventar: Status aller VMs/Container aller Umgebungen, Zuordnung zu Hosts, Aktionen.

- Status (an/aus, CPU, RAM, Disk, Node, Laufzeit) jede Minute über einen Aufruf je Umgebung
  (/cluster/resources) – unabhängig davon, ob der Agent erreichbar ist.
- Details (MAC-Adressen, Snapshots, Backups) alle 30 Minuten bzw. bei neuen VMs.
- Zuordnung zu Hosts über die MAC-Adressen der VM; zu Bauplänen über Umgebung + VMID.
"""

from __future__ import annotations

import json
import logging
import re
import threading
import time
from urllib.parse import quote

from . import backuptargets, proxmox
from .db import Database, now

log = logging.getLogger("syschecker.vms")

STATUS_EVERY = 60
DETAILS_EVERY = 30 * 60
MAC_RE = re.compile(r"(?:^|,)(?:virtio|e1000e?|rtl8139|vmxnet3|hwaddr)=([0-9A-Fa-f:]{17})")
ACTIONS = {"start": "starten", "shutdown": "herunterfahren", "reboot": "neu starten", "stop": "hart ausschalten"}


def macs_from_config(cfg: dict) -> list[str]:
    out = []
    for key, value in cfg.items():
        if re.match(r"^net\d+$", key) and isinstance(value, str):
            m = MAC_RE.search(value)
            if m:
                out.append(m.group(1).lower())
    return out


# --------------------------------------------------------------------------
# Abgleich
# --------------------------------------------------------------------------

def sync_cluster(db: Database, cluster: dict, details: bool = False, client=None) -> int:
    client = client or proxmox.ProxmoxClient(cluster, timeout=15)
    resources = client.resources()
    known = {r["vmid"]: r for r in db.query("SELECT * FROM proxmox_vms WHERE cluster_id = ?", (cluster["id"],))}
    backups: dict = {}
    if details:
        for node in sorted({r.get("node") for r in resources if r.get("node") and r.get("status") != "unknown"}):
            try:
                for b in client.backups(node):
                    seen_vol = {x["volid"] for x in backups.get(b["vmid"], [])}
                    if b["volid"] not in seen_vol:       # gemeinsamer Storage (PBS, NFS): auf jedem Node sichtbar
                        backups.setdefault(b["vmid"], []).append(b)
            except proxmox.ProxmoxError as e:
                log.info("Backups auf %s/%s nicht lesbar: %s", cluster["name"], node, e)
    seen = set()
    extra: dict = {}
    from . import recovery
    test_ids = recovery.test_vm_ids(db, cluster["id"])
    for r in resources:
        vmid = int(r["vmid"])
        # Test-VMs des Wiederherstellungstests gehören nicht ins Inventar: sonst nähmen Pläne („alle VMs“), Abdeckung,
        # Erreichbarkeit usw. sie wie echte VMs mit – ein vorhandener Eintrag fällt unten als „weg“ heraus
        if recovery.is_test_vm(r, test_ids):
            continue
        seen.add(vmid)
        kind = r.get("type") or "qemu"
        old = known.get(vmid) or {}
        row = {"cluster_id": cluster["id"], "vmid": vmid, "kind": kind, "node": r.get("node") or "",
               "name": r.get("name") or "", "status": r.get("status") or "", "template": 1 if r.get("template") else 0,
               "cpu": float(r.get("cpu") or 0), "maxcpu": int(r.get("maxcpu") or 0), "mem": int(r.get("mem") or 0),
               "maxmem": int(r.get("maxmem") or 0), "disk": int(r.get("disk") or 0),
               "maxdisk": int(r.get("maxdisk") or 0), "uptime": int(r.get("uptime") or 0),
               "tags": r.get("tags") or "", "macs": old.get("macs") or "", "snapshots_json": old.get("snapshots_json")
               or "[]", "backups_json": old.get("backups_json") or "[]", "details_at": old.get("details_at"),
               "smbios_uuid": old.get("smbios_uuid") or ""}
        if (details or not old) and not row["template"]:
            try:
                vmcfg = client.vm_config(row["node"], vmid, kind)
                row["macs"] = ",".join(macs_from_config(vmcfg))
                row["smbios_uuid"] = smbios_uuid(vmcfg)
                row["snapshots_json"] = json.dumps(client.snapshots(row["node"], vmid, kind))
                row["details_at"] = now()
                ip, guest = "", None
                if kind == "qemu" and row["status"] == "running" and re.match(r"^(1|enabled=1)",
                                                                                 str(vmcfg.get("agent") or "")):
                    guest = client.guest_info(row["node"], vmid)
                    ip = client.first_ipv4(guest)
                elif kind == "lxc" and row["status"] == "running":
                    guest = client.lxc_interfaces(row["node"], vmid)
                    ip = client.first_ipv4(guest)
                m = re.search(r"(?:^|,)ip=(\d+\.\d+\.\d+\.\d+)/", str(vmcfg.get("ipconfig0") or ""))
                extra[vmid] = {"ostype": str(vmcfg.get("ostype") or ""),
                               "cputype": str(vmcfg.get("cpu") or "").split(",")[0].replace("cputype=", ""),
                               "ip_guest": ip or (m.group(1) if m else old.get("ip_guest") or ""),
                               "guest_json": json.dumps(guest) if guest else old.get("guest_json")}
            except proxmox.ProxmoxError as e:
                log.info("Details zu VM %s nicht lesbar: %s", vmid, e)
        if details:
            row["backups_json"] = json.dumps(sorted(backups.get(vmid, []), key=lambda b: b["time"]))
        db.execute(
            "INSERT INTO proxmox_vms(cluster_id, vmid, kind, node, name, status, template, cpu, maxcpu, mem, maxmem, "
            "disk, maxdisk, uptime, tags, macs, snapshots_json, backups_json, details_at, smbios_uuid, updated_at) "
            "VALUES(:cluster_id, :vmid, :kind, :node, :name, :status, :template, :cpu, :maxcpu, :mem, :maxmem, "
            ":disk, :maxdisk, :uptime, :tags, :macs, :snapshots_json, :backups_json, :details_at, :smbios_uuid, "
            ":updated_at) "
            "ON CONFLICT(cluster_id, vmid) DO UPDATE SET kind = excluded.kind, node = excluded.node, "
            "name = excluded.name, status = excluded.status, template = excluded.template, cpu = excluded.cpu, "
            "maxcpu = excluded.maxcpu, mem = excluded.mem, maxmem = excluded.maxmem, disk = excluded.disk, "
            "maxdisk = excluded.maxdisk, uptime = excluded.uptime, tags = excluded.tags, macs = excluded.macs, "
            "snapshots_json = excluded.snapshots_json, backups_json = excluded.backups_json, "
            "details_at = excluded.details_at, smbios_uuid = excluded.smbios_uuid, updated_at = excluded.updated_at",
            dict(row, updated_at=now()))
    for vmid, e in extra.items():
        db.execute("UPDATE proxmox_vms SET ostype = ?, cputype = ?, ip_guest = ?, guest_json = ? "
                   "WHERE cluster_id = ? AND vmid = ?",
                   (e["ostype"], e["cputype"], e["ip_guest"], e["guest_json"], cluster["id"], vmid))
    gone = set(known) - seen
    for vmid in gone:
        db.execute("DELETE FROM proxmox_vms WHERE cluster_id = ? AND vmid = ?", (cluster["id"], vmid))
    link(db)
    from . import vmwatch
    vmwatch.check(db, cluster, client, known, now())
    return len(seen)


def smbios_uuid(vmcfg: dict) -> str:
    m = re.search(r"(?:^|,)uuid=([0-9a-fA-F-]{36})", str(vmcfg.get("smbios1") or ""))
    return m.group(1).lower() if m else ""


def link(db: Database) -> None:
    """VMs mit Hosts und Bauplänen verbinden.

    MAC-Adressen meldet der Agent selbst – ein Host könnte also die MAC einer fremden VM angeben. Deshalb:
    1. Bauplan (Umgebung + VMID) zuerst,
    2. sonst SMBIOS-UUID (Agent liest sie als root, Proxmox kennt sie aus der VM-Konfiguration),
    3. sonst MAC – aber nur, wenn genau ein Host sie meldet und keine UUID dagegen spricht.
    """
    hosts_by_mac: dict = {}
    host_uuid: dict = {}
    for h in db.query("SELECT id, facts_json FROM hosts"):
        facts = json.loads(h["facts_json"] or "{}")
        uuid = str((facts.get("hardware") or {}).get("uuid") or "").lower()
        if uuid:
            host_uuid[h["id"]] = uuid
        macs = {str(n["mac"]).lower() for n in facts.get("network") or [] if isinstance(n, dict) and n.get("mac")}
        macs |= {str(i["mac"]).lower() for i in (facts.get("net") or {}).get("interfaces") or []
                 if isinstance(i, dict) and i.get("mac") and i.get("kind") in (None, "physical", "ethernet")}
        for mac in macs:
            hosts_by_mac.setdefault(mac, set()).add(h["id"])
    by_uuid = {u: hid for hid, u in host_uuid.items()}
    plans = {}
    for p in db.query("SELECT id, host_id, plan_json FROM host_plans WHERE method = 'proxmox'"):
        px = json.loads(p["plan_json"]).get("proxmox") or {}
        if px.get("vmid"):
            plans[(px.get("cluster"), int(px["vmid"]))] = p
    from .vmmove import moved_away
    left_behind = moved_away(db)
    for vm in db.query("SELECT cluster_id, vmid, macs, smbios_uuid, host_id, team_id FROM proxmox_vms"):
        if (vm["cluster_id"], vm["vmid"]) in left_behind:       # alte Kopie nach Umzug in eine andere Umgebung
            db.execute("UPDATE proxmox_vms SET host_id = NULL, plan_id = NULL WHERE cluster_id = ? AND vmid = ?",
                       (vm["cluster_id"], vm["vmid"]))
            continue
        plan = plans.get((vm["cluster_id"], vm["vmid"]))
        vm_uuid = vm["smbios_uuid"] or ""
        host_id = plan["host_id"] if plan and plan["host_id"] else None
        if not host_id and vm_uuid in by_uuid:
            host_id = by_uuid[vm_uuid]
        if not host_id:
            claimants = set()
            for m in (vm["macs"] or "").split(","):
                claimants |= hosts_by_mac.get(m, set())
            if len(claimants) == 1:
                cand = next(iter(claimants))
                if not (vm_uuid and host_uuid.get(cand) and host_uuid[cand] != vm_uuid):
                    host_id = cand
        db.execute("UPDATE proxmox_vms SET host_id = ?, plan_id = ? WHERE cluster_id = ? AND vmid = ?",
                   (host_id, plan["id"] if plan else None, vm["cluster_id"], vm["vmid"]))
        if host_id and not vm["host_id"] and vm["team_id"]:        # jetzt mit Agent: die Maschine übernimmt das Team der VM
            db.execute("UPDATE hosts SET team_id = ? WHERE id = ? AND team_id IS NULL", (vm["team_id"], host_id))
            db.execute("UPDATE proxmox_vms SET team_id = NULL WHERE cluster_id = ? AND vmid = ?", (vm["cluster_id"], vm["vmid"]))


_lock = threading.Lock()
_last = {"status": 0.0, "details": 0.0}


def sync_all(db: Database, details: bool = False) -> dict:
    result = {}
    for cluster in proxmox.list_clusters(db):
        if not proxmox.configured(cluster):
            continue
        try:
            result[cluster["name"]] = sync_cluster(db, cluster, details)
            db.set_setting(f"pve_sync_error_{cluster['id']}", "")
        except (proxmox.ProxmoxError, OSError, ValueError) as e:
            db.set_setting(f"pve_sync_error_{cluster['id']}", str(e)[:300])
            result[cluster["name"]] = f"Fehler: {e}"
    db.set_setting("pve_last_sync", str(now()))
    return result


def scheduled_task(db: Database):
    def proxmox_sync_if_due(now_ts: float) -> None:
        asked = float(db.get_setting("proxmox_refresh_soon") or 0)
        if asked > _last["status"]:                # Aktion in einem anderen Prozess (Rolle web)
            _last["status"] = 0.0
        if now_ts - _last["status"] < STATUS_EVERY or not proxmox.list_clusters(db):
            return
        details = now_ts - _last["details"] >= DETAILS_EVERY
        _last["status"] = now_ts
        if details:
            _last["details"] = now_ts

        def run():
            if not _lock.acquire(blocking=False):
                return
            try:
                sync_all(db, details)
                if details:
                    from . import safety
                    safety.prune_expired(db)
            finally:
                _lock.release()
        threading.Thread(target=run, name="proxmox-sync", daemon=True).start()
    return proxmox_sync_if_due


# --------------------------------------------------------------------------
# Abfragen für die Oberfläche
# --------------------------------------------------------------------------

def _decorate(vm: dict, last_backup=None) -> dict:
    vm["snapshots"] = json.loads(vm.pop("snapshots_json", None) or "[]")
    vm["backups"] = json.loads(vm.pop("backups_json", None) or "[]")
    if last_backup:                      # zählt auch, was nur am externen Ziel liegt; Zwischenablagen nicht
        vm["last_backup"] = last_backup(vm["cluster_id"], vm["vmid"], vm["backups"])
    vm["cpu_pct"] = round(vm["cpu"] * 100, 1) if vm.get("cpu") is not None else None
    vm["mem_pct"] = round(100 * vm["mem"] / vm["maxmem"]) if vm.get("maxmem") else None
    # Tatsächliches System: vom Agent, sonst vom QEMU-Guest-Agent – der Proxmox-„OS-Typ“ ist bei
    # Cloud-Image-Templates oft nicht gesetzt
    try:
        guest_os = ((json.loads(vm.get("guest_json") or "{}") or {}).get("os") or {})
    except (TypeError, ValueError):
        guest_os = {}
    vm["os_name"] = vm.get("host_os") or guest_os.get("pretty-name") or guest_os.get("name") or ""
    vm["ips"], vm["ips_at"] = vm_ips(vm)
    return vm


# Netzwerkkarten, deren Adressen nur innerhalb der VM gelten (Docker, Bridges für Container …)
_INNER_NICS = re.compile(r"^(veth|docker|br-|virbr|cni|flannel|cali|vxlan|tun|tap|wg|lxcbr|kube)")


def vm_ips(vm: dict) -> tuple[list[dict], int]:
    """Adressen einer VM für die Anzeige: fest eingetragen, vom QEMU-Guest-Agent bzw. aus dem Container,
    sonst die zuletzt bekannte (z. B. Cloud-Init). Ohne Loopback, Link-local und interne Brücken.
    Liefert ([{ip, nic, src}], Zeitpunkt der Guest-Daten oder 0)."""
    out: list[dict] = []
    seen: set[str] = set()

    def add(ip: str, nic: str, src: str) -> None:
        addr = ip.split("/")[0].strip()
        if not addr or addr in seen or addr.startswith(("127.", "169.254.", "fe80:")) or addr == "::1":
            return
        seen.add(addr)
        out.append({"ip": addr, "nic": nic, "src": src})

    if vm.get("ip_manual"):
        add(vm["ip_manual"], "", "manual")
    at = 0
    try:
        guest = json.loads(vm.get("guest_json") or "null") or {}
    except (TypeError, ValueError):
        guest = {}
    if isinstance(guest, dict) and not guest.get("error"):
        at = int(guest.get("at") or 0)
        for iface in guest.get("interfaces") or []:
            if _INNER_NICS.match(str(iface.get("name") or "")):
                continue
            for ip in iface.get("ips") or []:
                add(str(ip), str(iface.get("name") or ""), "guest")
    if vm.get("ip_guest") and vm["ip_guest"] not in seen:
        add(vm["ip_guest"], "", "known")
    return out, at


def list_vms(db: Database) -> list[dict]:
    rows = db.query("SELECT v.*, c.name AS cluster, h.hostname, h.last_seen AS host_last_seen, h.os_pretty AS host_os, "
                    "p.hostname AS plan_name, "
                    "p.plan_json FROM proxmox_vms v JOIN proxmox_clusters c ON c.id = v.cluster_id "
                    "LEFT JOIN hosts h ON h.id = v.host_id LEFT JOIN host_plans p ON p.id = v.plan_id "
                    "ORDER BY c.name, v.template, v.name COLLATE NOCASE")
    clusters = {c["id"]: c for c in proxmox.list_clusters(db)}
    moved = {(m["src_cluster_id"], m["src_vmid"]): m for m in db.query(
        "SELECT m.src_cluster_id, m.src_vmid, m.dst_cluster_id, m.dst_vmid, c.name AS dst_cluster FROM vm_moves m "
        "LEFT JOIN proxmox_clusters c ON c.id = m.dst_cluster_id WHERE m.kind = 'cluster' AND m.status = 'fertig' "
        "ORDER BY m.id")}
    last_backup = backuptargets.last_backups(db)
    for r in rows:
        r["moved_to"] = moved.get((r["cluster_id"], r["vmid"]))
        r["managed"] = json.loads(r.pop("plan_json"))["managed"] if r.get("plan_json") and \
            "managed" in json.loads(r["plan_json"]) else None
        r["stage"] = proxmox.stage_of(clusters.get(r["cluster_id"]) or {}, r.get("node") or "")
        _decorate(r, last_backup)
    return rows


def capacity(db: Database, rows: list[dict]) -> dict:
    """Arbeitsspeicher und Kerne je Node: von laufenden VMs genutzt, an sie vergeben und vorhanden. Vorhanden kommt aus
    der Zustandsprüfung der Umgebung (0 = noch nicht geprüft). -> {"nodes": [...], "total": {...}}"""
    hardware = {}
    for r in db.query("SELECT cluster_id, data_json FROM pve_health"):
        for n in json.loads(r["data_json"] or "{}").get("nodes") or []:
            hardware[(r["cluster_id"], n["node"])] = n
    nodes: dict[tuple, dict] = {}
    for v in rows:
        if v["template"] or v["status"] != "running":
            continue
        key = (v["cluster_id"], v["node"])
        n = nodes.setdefault(key, {"cluster_id": v["cluster_id"], "cluster": v["cluster"], "node": v["node"], "running": 0,
                                   "mem_used": 0, "mem_assigned": 0, "cores_assigned": 0})
        n["running"] += 1
        n["mem_used"] += v["mem"] or 0
        n["mem_assigned"] += v["maxmem"] or 0
        n["cores_assigned"] += v["maxcpu"] or 0
    for key, n in nodes.items():
        hw = hardware.get(key) or {}
        n.update(mem_total=hw.get("maxmem") or 0, cores_total=hw.get("maxcpu") or 0, swap_used=hw.get("swap") or 0,
                 swap_total=hw.get("maxswap") or 0)
    out = sorted(nodes.values(), key=lambda n: (n["cluster"], n["node"]))
    total = {k: sum(n[k] for n in out) for k in ("running", "mem_used", "mem_assigned", "mem_total", "cores_assigned",
                                                 "cores_total", "swap_used", "swap_total")}
    if any(not n["mem_total"] for n in out):               # Summe nur, wenn jeder Node bekannt ist – sonst wäre sie falsch
        total["mem_total"] = total["cores_total"] = 0
    return {"nodes": out, "total": total}


def cluster_counts(db: Database, cluster_id: int) -> tuple[int, int]:
    """Anzahl VMs und Templates einer Umgebung im Inventar."""
    n = db.one("SELECT SUM(template = 0) AS vms, SUM(template = 1) AS tpl FROM proxmox_vms WHERE cluster_id = ?",
               (cluster_id,))
    return n["vms"] or 0, n["tpl"] or 0


def clean_ip(ip: str) -> str:
    """Feste Ping-IP prüfen: '' (automatisch) oder eine IPv4-Adresse; sonst ValueError."""
    import ipaddress
    ip = (ip or "").strip()
    if ip:
        try:
            ip = str(ipaddress.IPv4Address(ip))
        except ValueError:
            raise ValueError("Ungültige IPv4-Adresse")
    return ip


def set_ip_manual(db: Database, cluster_id: int, vmid: int, ip: str) -> None:
    """Feste IP für den Ping einer VM ohne Agent setzen (leer = vom Guest-Agent bzw. aus Cloud-Init)."""
    db.execute("UPDATE proxmox_vms SET ip_manual = ?, ping_alert = 0, ping_ok_at = NULL WHERE cluster_id = ? "
               "AND vmid = ?", (ip, cluster_id, vmid))


def vm_for_host(db: Database, host_id: str) -> dict | None:
    row = db.one("SELECT v.*, c.name AS cluster, h.os_pretty AS host_os FROM proxmox_vms v "
                 "JOIN proxmox_clusters c ON c.id = v.cluster_id LEFT JOIN hosts h ON h.id = v.host_id "
                 "WHERE v.host_id = ? ORDER BY v.updated_at DESC LIMIT 1", (host_id,))
    if not row:
        return None
    row = _decorate(row, backuptargets.last_backups(db))
    row["stage"] = proxmox.stage_of(proxmox.get_cluster(db, row["cluster_id"]) or {}, row.get("node") or "")
    return row


def set_adopted(db: Database, cluster_id: int, vmid: int, on: bool) -> None:
    """VM ohne Agent in der Serverliste führen (oder wieder herausnehmen). An der VM selbst ändert sich nichts."""
    db.execute("UPDATE proxmox_vms SET adopted = ? WHERE cluster_id = ? AND vmid = ? AND template = 0",
               (1 if on else 0, cluster_id, vmid))


def set_auto_start(db: Database, cluster_id: int, vmid: int, on: bool) -> None:
    """Nach einem unerwarteten Ausfall automatisch wieder starten (vmwatch.py)."""
    db.execute("UPDATE proxmox_vms SET auto_start = ?, auto_start_note = '' WHERE cluster_id = ? AND vmid = ? "
               "AND template = 0", (1 if on else 0, cluster_id, vmid))


def without_agent(rows: list[dict]) -> list[dict]:
    """Echte VMs ohne Agent, die sich in die Serverliste übernehmen lassen."""
    return [v for v in rows if not v["template"] and not v["host_id"] and not v.get("moved_to")]


def get_vm(db: Database, cluster_id: int, vmid: int) -> dict | None:
    row = db.one("SELECT v.*, c.name AS cluster, h.os_pretty AS host_os FROM proxmox_vms v "
                 "JOIN proxmox_clusters c ON c.id = v.cluster_id LEFT JOIN hosts h ON h.id = v.host_id "
                 "WHERE v.cluster_id = ? AND v.vmid = ?", (cluster_id, vmid))
    if not row:
        return None
    row = _decorate(row, backuptargets.last_backups(db))
    row["stage"] = proxmox.stage_of(proxmox.get_cluster(db, cluster_id) or {}, row.get("node") or "")
    row["restore_test"] = db.one("SELECT ts, ok, volid, backup_time, duration, message FROM vm_restore_tests "
                                 "WHERE cluster_id = ? AND vmid = ? ORDER BY id DESC LIMIT 1", (cluster_id, vmid))
    return row


# --------------------------------------------------------------------------
# Aktionen
# --------------------------------------------------------------------------

def action(db: Database, cluster_id: int, vmid: int, what: str, client=None, by: str = "") -> str:
    from . import tasks
    vm = get_vm(db, cluster_id, vmid) or {}
    with tasks.track(db, "vm_action", f"VM {vmid} {vm.get('name') or ''}: {ACTIONS.get(what, what)}".replace("  ", " "),
                     by, f"{vm.get('cluster') or cluster_id}/{vmid}", f"/vms/{cluster_id}/{vmid}") as tid:
        upid = _action(db, cluster_id, vmid, what, client)
        tasks.log_line(db, tid, f"Proxmox-Aufgabe {upid}")
        return upid


def _action(db: Database, cluster_id: int, vmid: int, what: str, client=None) -> str:
    vm = get_vm(db, cluster_id, vmid)
    if not vm:
        raise proxmox.ProxmoxError("VM nicht (mehr) im Inventar")
    if vm["template"]:
        raise proxmox.ProxmoxError("Templates werden nicht gesteuert")
    cluster = proxmox.get_cluster(db, cluster_id)
    client = client or proxmox.ProxmoxClient(cluster, timeout=30)
    proxmox.locate(db, vm, client)
    upid = client.vm_action(vm["node"], vmid, what, vm["kind"])
    expected = {"start": "running", "stop": "stopped", "shutdown": "stopped"}.get(what)
    if expected:
        db.execute("UPDATE proxmox_vms SET status = ? WHERE cluster_id = ? AND vmid = ?",
                   (expected if what != "shutdown" else "shutting_down", cluster_id, vmid))   # bis zum Abgleich
    return upid


def delete(db: Database, cluster_id: int, vmid: int, client=None, wait: bool = True, by: str = "") -> None:
    """VM stoppen (falls nötig) und samt Disks löschen."""
    from . import tasks
    vm = get_vm(db, cluster_id, vmid) or {}
    with tasks.track(db, "vm_action", f"VM {vmid} {vm.get('name') or ''}: löschen".replace("  ", " "), by,
                     f"{vm.get('cluster') or cluster_id}/{vmid}", f"/vms/{cluster_id}/{vmid}"):
        _delete(db, cluster_id, vmid, client, wait)


def _delete(db: Database, cluster_id: int, vmid: int, client=None, wait: bool = True) -> None:
    vm = get_vm(db, cluster_id, vmid)
    if not vm:
        raise proxmox.ProxmoxError("VM nicht (mehr) im Inventar")
    if vm["template"]:
        raise proxmox.ProxmoxError("Templates werden nicht gelöscht")
    cluster = proxmox.get_cluster(db, cluster_id)
    client = client or proxmox.ProxmoxClient(cluster, timeout=60)
    proxmox.locate(db, vm, client)
    if vm["status"] == "running":
        upid = client.vm_action(vm["node"], vmid, "stop", vm["kind"])
        if wait:
            client.wait_task(vm["node"], upid, timeout=180)
    upid = client.vm_delete(vm["node"], vmid, vm["kind"])
    if wait:
        client.wait_task(vm["node"], upid, timeout=600)
    db.execute("DELETE FROM proxmox_vms WHERE cluster_id = ? AND vmid = ?", (cluster_id, vmid))
    if vm.get("plan_id"):
        db.plan_log(vm["plan_id"], f"VM {vmid} in Proxmox gelöscht", "gelöscht")


def add_nic(db: Database, vm: dict, nic: dict, client=None) -> str:
    """Zusätzliche Netzwerkkarte an eine bestehende VM hängen (Hotplug). Liefert den Proxmox-Namen (net1 …)."""
    cluster = proxmox.get_cluster(db, vm["cluster_id"])
    client = client or proxmox.ProxmoxClient(cluster, timeout=60)
    proxmox.locate(db, vm, client)
    path = f"/nodes/{quote(vm['node'])}/qemu/{vm['vmid']}/config"
    cfg = client.request("GET", path) or {}
    free = next((f"net{i}" for i in range(1, 8) if f"net{i}" not in cfg), None)
    if not free:
        raise proxmox.ProxmoxError("Keine freie Netzwerkkarte mehr (net1–net7 belegt)")
    client.request("POST", path, {free: proxmox.nic_device(nic, cluster.get("bridge") or "vmbr0")})
    return free


def remove_nic(db: Database, vm: dict, mac: str, client=None) -> str:
    """Netzwerkkarte mit dieser MAC von der VM entfernen (nie net0)."""
    cluster = proxmox.get_cluster(db, vm["cluster_id"])
    client = client or proxmox.ProxmoxClient(cluster, timeout=60)
    proxmox.locate(db, vm, client)
    path = f"/nodes/{quote(vm['node'])}/qemu/{vm['vmid']}/config"
    cfg = client.request("GET", path) or {}
    name = next((k for k, v in cfg.items() if re.match(r"^net[1-9]\d*$", k) and mac.lower() in str(v).lower()), None)
    if not name:
        raise proxmox.ProxmoxError(f"Keine zusätzliche Netzwerkkarte mit MAC {mac} an der VM")
    client.request("POST", path, {"delete": name})
    return name


def rebuild(db: Database, vm: dict | None, plan_id: int, host_id: str | None, who: str, backup: bool) -> bool:
    """VM (optional nach einem Backup) löschen und nach dem Bauplan neu erstellen. Läuft im Hintergrund.
    False, wenn für den Bauplan gerade schon erstellt/neu aufgesetzt wird."""
    from . import safety
    from .web_plans import reset_for_reinstall
    if not proxmox.claim_build(db, plan_id):
        return False

    def run():
        try:
            if vm:
                if backup:
                    db.plan_log(plan_id, f"Sichere VM {vm['vmid']} vor dem Neu-Aufsetzen (vzdump) …")
                    try:
                        storage = safety.backup_vm(db, vm,
                                                   f"syschecker: vor Neu-Aufsetzen von {{{{guestname}}}} ({who})")
                    except (proxmox.ProxmoxError, OSError) as e:
                        db.plan_log(plan_id, f"Backup fehlgeschlagen – VM {vm['vmid']} wurde NICHT gelöscht: {e}")
                        return
                    db.plan_log(plan_id, f"Backup von VM {vm['vmid']} auf {storage} fertig")
                try:
                    delete(db, vm["cluster_id"], vm["vmid"])
                except proxmox.ProxmoxError as e:
                    db.plan_log(plan_id, f"Neu aufsetzen: Löschen fehlgeschlagen ({e})", "fehlgeschlagen")
                    return
            if host_id:
                db.delete_host(host_id)          # neue Installation meldet sich als neuer Host
            reset_for_reinstall(db, db.get_plan(plan_id))
            db.plan_log(plan_id, f"Neu aufsetzen durch {who}", "geplant")
            proxmox.build_vm(db, plan_id, claimed=True)
        finally:
            proxmox.release_build(db, plan_id)
    threading.Thread(target=run, name=f"vm-rebuild-{plan_id}", daemon=True).start()
    return True


def plan_vm(db: Database, plan: dict) -> dict | None:
    """VM eines Bauplans aus dem Inventar (bei Bedarf frisch aus Proxmox); None, wenn es sie nicht (mehr) gibt."""
    px = plan.get("proxmox") or {}
    if not px.get("vmid") or not px.get("cluster"):
        return None
    vm = get_vm(db, px["cluster"], px["vmid"])
    if not vm:
        cluster = proxmox.get_cluster(db, px["cluster"])
        if cluster:
            sync_cluster(db, cluster)       # ProxmoxError geht an den Aufrufer
            vm = get_vm(db, px["cluster"], px["vmid"])
    return vm


SNAP_NAME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_-]{1,39}$")


def _client_for(db: Database, vm: dict, timeout: int = 60):
    cluster = proxmox.get_cluster(db, vm["cluster_id"])
    if not cluster:
        raise proxmox.ProxmoxError("Proxmox-Umgebung existiert nicht mehr")
    return proxmox.ProxmoxClient(cluster, timeout=timeout)


def refresh_guest(db: Database, vm: dict, client=None) -> dict:
    """Guest-Agent-Infos einer VM jetzt lesen (nur lesend – gilt auch für fremde VMs)."""
    client = client or _client_for(db, vm, timeout=20)
    proxmox.locate(db, vm, client)
    info = client.guest_info(vm["node"], vm["vmid"])
    ip = client.first_ipv4(info)
    db.execute("UPDATE proxmox_vms SET guest_json = ?, ip_guest = CASE WHEN ? != '' THEN ? ELSE ip_guest END "
               "WHERE cluster_id = ? AND vmid = ?", (json.dumps(info), ip, ip, vm["cluster_id"], vm["vmid"]))
    return info


def _refresh_snapshots(db: Database, vm: dict, client) -> None:
    snaps = client.snapshots(vm["node"], vm["vmid"], vm["kind"])
    db.execute("UPDATE proxmox_vms SET snapshots_json = ? WHERE cluster_id = ? AND vmid = ?",
               (json.dumps(snaps), vm["cluster_id"], vm["vmid"]))


def refresh_backups(db: Database, vm: dict, client=None) -> list[dict]:
    """Backups einer VM jetzt neu lesen (z. B. nach einer Sicherung), statt auf den Detail-Abgleich zu warten."""
    client = client or _client_for(db, vm, timeout=30)
    proxmox.locate(db, vm, client)
    backups = sorted((b for b in client.backups(vm["node"]) if b["vmid"] == vm["vmid"]), key=lambda b: b["time"])
    db.execute("UPDATE proxmox_vms SET backups_json = ? WHERE cluster_id = ? AND vmid = ?",
               (json.dumps(backups), vm["cluster_id"], vm["vmid"]))
    return backups


def _snap_task(db: Database, vm: dict, title: str, by: str):
    from . import tasks
    return tasks.track(db, "vm_snapshot", f"VM {vm['vmid']} {vm.get('name') or ''}: {title}".replace("  ", " "), by,
                       f"{vm.get('cluster') or vm['cluster_id']}/{vm['vmid']}", f"/vms/{vm['cluster_id']}/{vm['vmid']}")


def snapshot(db: Database, vm: dict, name: str, description: str, vmstate: bool = False, client=None,
             by: str = "") -> None:
    with _snap_task(db, vm, f"Snapshot {name} anlegen", by):
        _snapshot(db, vm, name, description, vmstate, client)


def _snapshot(db: Database, vm: dict, name: str, description: str, vmstate: bool = False, client=None) -> None:
    if not SNAP_NAME_RE.match(name or ""):
        raise proxmox.ProxmoxError("Snapshot-Name: Buchstabe am Anfang, dann Buchstaben, Ziffern, _ und - (2–40)")
    client = client or _client_for(db, vm)
    proxmox.locate(db, vm, client)
    upid = client.snapshot_create(vm["node"], vm["vmid"], name, description, vm["kind"], vmstate)
    client.wait_task(vm["node"], upid, timeout=1800)
    _refresh_snapshots(db, vm, client)


def snapshot_delete(db: Database, vm: dict, name: str, client=None, by: str = "") -> None:
    with _snap_task(db, vm, f"Snapshot {name} löschen", by):
        _snapshot_delete(db, vm, name, client)


def _snapshot_delete(db: Database, vm: dict, name: str, client=None) -> None:
    if name not in {s["name"] for s in vm["snapshots"]}:
        raise proxmox.ProxmoxError("Snapshot nicht (mehr) vorhanden")
    client = client or _client_for(db, vm)
    proxmox.locate(db, vm, client)
    upid = client.snapshot_delete(vm["node"], vm["vmid"], name, vm["kind"])
    client.wait_task(vm["node"], upid, timeout=1800)
    _refresh_snapshots(db, vm, client)


def rollback(db: Database, vm: dict, name: str, start: bool, client=None, by: str = "") -> None:
    """VM auf einen Snapshot zurücksetzen. Alles danach Geänderte geht verloren."""
    with _snap_task(db, vm, f"auf Snapshot {name} zurücksetzen", by):
        _rollback(db, vm, name, start, client)


def _rollback(db: Database, vm: dict, name: str, start: bool, client=None) -> None:
    if name not in {s["name"] for s in vm["snapshots"]}:
        raise proxmox.ProxmoxError("Snapshot nicht (mehr) vorhanden")
    client = client or _client_for(db, vm)
    proxmox.locate(db, vm, client)
    upid = client.snapshot_rollback(vm["node"], vm["vmid"], name, vm["kind"], start)
    client.wait_task(vm["node"], upid, timeout=1800)
    _refresh_snapshots(db, vm, client)
    refresh_soon(db)


def refresh_soon(db: Database) -> None:
    """Nach einer Aktion: Status beim nächsten Durchlauf sofort abgleichen – auch wenn der Abgleich in einem
    anderen Prozess läuft (Rollen web/worker), daher zusätzlich als Einstellung in der Datenbank."""
    _last["status"] = 0.0
    db.set_setting("proxmox_refresh_soon", str(time.time()))
