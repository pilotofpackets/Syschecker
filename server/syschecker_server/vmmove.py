"""VMs verschieben: auf einen anderen Node desselben Clusters (Proxmox-Migration) oder in eine andere Proxmox-Umgebung,
z. B. von Test nach Produktion (Proxmox-Remote-Migration).

- **Node → Node:** ``POST /nodes/{node}/qemu/{vmid}/migrate`` (laufende VMs live, lokale Platten werden mitkopiert),
  Container per Neustart-Migration.
- **Umgebung → Umgebung:** ``POST /nodes/{node}/qemu/{vmid}/remote_migrate``. Der Quell-Cluster verbindet sich
  dabei selbst mit dem Ziel – mit Adresse, API-Token und Zertifikats-Fingerprint der Ziel-Umgebung, die syschecker
  ihm für diesen Auftrag mitgibt. Die VM landet auf dem Node, zu dem die Adresse gehört; deshalb muss jeder Ziel-Node
  als Node-Adresse der Ziel-Umgebung hinterlegt sein. Die Quell-VM bleibt standardmäßig ausgeschaltet stehen.
  Proxmox kennzeichnet die Remote-Migration als experimentell.

Beides läuft im Hintergrund; der Stand steht in ``vm_moves``. Danach zieht syschecker Inventar, Bauplan und
Sicherungspläne nach. Gilt auch für fremde VMs ohne Agent (reiner Proxmox-Teil).
"""

from __future__ import annotations

import json
import logging
import threading
from urllib.parse import quote

from . import proxmox
from .db import Database, now

log = logging.getLogger("syschecker.vmmove")

TIMEOUT = 24 * 3600
notifier = None          # wird beim Start gesetzt (main)


_SELECT = ("SELECT m.*, s.name AS src_cluster, d.name AS dst_cluster FROM vm_moves m "
           "LEFT JOIN proxmox_clusters s ON s.id = m.src_cluster_id "
           "LEFT JOIN proxmox_clusters d ON d.id = m.dst_cluster_id")


def _out(r: dict) -> dict:
    r["options"] = json.loads(r.pop("options_json") or "{}")
    return r


def moves(db: Database, cluster_id: int | None = None, vmid: int | None = None, limit: int = 50) -> list[dict]:
    """Umzüge, neueste zuerst – alle oder die einer VM (als Quelle oder Ziel)."""
    sql, args = _SELECT, ()
    if cluster_id is not None:
        sql += " WHERE (m.src_cluster_id = ? AND m.src_vmid = ?) OR (m.dst_cluster_id = ? AND m.dst_vmid = ?)"
        args = (cluster_id, vmid, cluster_id, vmid)
    return [_out(r) for r in db.query(sql + " ORDER BY m.id DESC LIMIT ?", args + (int(limit),))]


def get_move(db: Database, move_id: int) -> dict | None:
    r = db.one(_SELECT + " WHERE m.id = ?", (int(move_id),))
    return _out(r) if r else None


def running(db: Database, cluster_id: int, vmid: int) -> bool:
    return bool(db.one("SELECT id FROM vm_moves WHERE status IN ('läuft', 'Abgleich') AND src_cluster_id = ? "
                       "AND src_vmid = ?", (cluster_id, vmid)))


def moved_away(db: Database) -> set[tuple[int, int]]:
    """Quell-VMs fertiger Umzüge in eine andere Umgebung, die stehen geblieben sind (Kopie, ausgeschaltet).
    Sie gehören nicht mehr zum Host – der läuft jetzt in der Ziel-Umgebung."""
    return {(r["src_cluster_id"], r["src_vmid"]) for r in
            db.query("SELECT src_cluster_id, src_vmid FROM vm_moves WHERE kind = 'cluster' "
                     "AND status IN ('fertig', 'Abgleich')")}


def _record(db: Database, vm: dict, kind: str, dst_cluster: int, dst_vmid: int, dst_node: str, options: dict,
            user: str) -> int:
    cur = db.execute("INSERT INTO vm_moves(kind, created_by, created_at, name, src_cluster_id, src_vmid, src_node, "
                     "dst_cluster_id, dst_vmid, dst_node, options_json) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                     (kind, user, now(), vm.get("name") or "", vm["cluster_id"], vm["vmid"], vm.get("node") or "",
                      dst_cluster, dst_vmid, dst_node, json.dumps(options)))
    move_id = int(cur.lastrowid)
    from . import tasks
    where = f"Node {dst_node}" if kind == "node" else f"Umgebung {dst_cluster}, Node {dst_node}"
    tid = tasks.start(db, "vm_move", f"VM {vm['vmid']} {vm.get('name') or ''} → {where}".replace("  ", " "), user,
                      f"{vm.get('cluster') or vm['cluster_id']}/{vm['vmid']}", f"/vms/{vm['cluster_id']}/{vm['vmid']}",
                      {"move_id": move_id})
    db.execute("UPDATE vm_moves SET task_id = ? WHERE id = ?", (tid, move_id))
    return move_id


def _finish(db: Database, move_id: int, ok: bool, message: str) -> None:
    db.execute("UPDATE vm_moves SET status = ?, message = ?, finished_at = ? WHERE id = ?",
               ("fertig" if ok else "fehlgeschlagen", message[:1000], now(), move_id))
    m = get_move(db, move_id)
    if m and m.get("task_id"):
        from . import tasks
        tasks.log_line(db, m["task_id"], message)
        tasks.finish(db, m["task_id"], ok, message)
    if notifier and m:
        title = (f"VM {m['name'] or m['src_vmid']} verschoben" if ok else
                 f"VM {m['name'] or m['src_vmid']} verschieben fehlgeschlagen")
        notifier.emit("vm_moved" if ok else "vm_move_failed", title, message[:500])


def _run(target, *args) -> None:
    threading.Thread(target=target, args=args, name="vm-move", daemon=True).start()


# --------------------------------------------------------------------------
# Node → Node (gleiche Umgebung)
# --------------------------------------------------------------------------

def start_node_move(db: Database, vm: dict, target_node: str, user: str, client=None, wait: bool = False) -> int:
    """Migration auf einen anderen Node desselben Clusters starten. ValueError/ProxmoxError, wenn es nicht geht."""
    if vm.get("template"):
        raise ValueError("Templates werden nicht verschoben")
    if running(db, vm["cluster_id"], vm["vmid"]):
        raise ValueError("Für diese VM läuft bereits ein Umzug")
    cluster = proxmox.get_cluster(db, vm["cluster_id"])
    if not cluster:
        raise ValueError("Proxmox-Umgebung existiert nicht mehr")
    client = client or proxmox.ProxmoxClient(cluster, timeout=60)
    proxmox.locate(db, vm, client)
    target_node = (target_node or "").strip()
    if target_node == vm["node"]:
        raise ValueError(f"Die VM läuft bereits auf {target_node}")
    if target_node not in client.nodes():
        raise ValueError(f"Node „{target_node}“ gibt es in der Umgebung {cluster['name']} nicht")
    kind = vm.get("kind") or "qemu"
    live = vm.get("status") == "running"
    data = {"target": target_node}
    if kind == "qemu":
        data.update({"online": 1 if live else 0, "with-local-disks": 1})
    elif live:
        data["restart"] = 1                     # Container: kurz anhalten, verschieben, wieder starten
    move_id = _record(db, vm, "node", vm["cluster_id"], vm["vmid"], target_node, data, user)
    upid = client.request("POST", f"/nodes/{quote(vm['node'])}/{kind}/{int(vm['vmid'])}/migrate", data)

    def work():
        try:
            client.wait_task(vm["node"], upid, timeout=TIMEOUT)
        except proxmox.ProxmoxError as e:
            _finish(db, move_id, False, f"Migration auf {target_node} fehlgeschlagen: {e}")
            return
        db.execute("UPDATE proxmox_vms SET node = ? WHERE cluster_id = ? AND vmid = ?",
                   (target_node, vm["cluster_id"], vm["vmid"]))
        _finish(db, move_id, True, f"{vm['node']} → {target_node}" + (" (live)" if live and kind == "qemu" else ""))
    if wait:
        work()
    else:
        _run(work)
    return move_id


# --------------------------------------------------------------------------
# Umgebung → Umgebung (z. B. Test → Produktion)
# --------------------------------------------------------------------------

def node_addresses(cfg: dict) -> dict[str, tuple[str, int, str]]:
    """Welcher Node steckt hinter welcher Node-Adresse einer Umgebung? -> {Node: (Host, Port, Fingerprint)}"""
    out: dict = {}
    for url in proxmox.endpoints(cfg):
        single = proxmox.ProxmoxClient(dict(cfg, url=url, fallback_urls="", id=f"move:{url}"), timeout=10)
        try:
            local = next((n.get("name") for n in single.request("GET", "/cluster/status") or []
                          if n.get("type") == "node" and n.get("local")), None)
            if local and local not in out:
                out[local] = single.endpoint()
        except proxmox.ProxmoxError as e:
            log.info("Node-Adresse %s nicht nutzbar: %s", url, e)
    return out


def start_cluster_move(db: Database, vm: dict, dst_cluster_id: int, target_node: str, storage: str, bridge: str,
                       delete_source: bool, user: str, client=None, dst_client=None, wait: bool = False) -> int:
    """VM per Remote-Migration in eine andere Umgebung schieben. ValueError/ProxmoxError, wenn es nicht geht."""
    if vm.get("template"):
        raise ValueError("Templates werden nicht verschoben")
    if running(db, vm["cluster_id"], vm["vmid"]):
        raise ValueError("Für diese VM läuft bereits ein Umzug")
    src = proxmox.get_cluster(db, vm["cluster_id"])
    dst = proxmox.get_cluster(db, dst_cluster_id)
    if not src or not dst:
        raise ValueError("Proxmox-Umgebung existiert nicht (mehr)")
    if src["id"] == dst["id"]:
        raise ValueError("Ziel ist dieselbe Umgebung – dafür „Auf anderen Node“ nehmen")
    if not proxmox.configured(dst):
        raise ValueError(f"Umgebung {dst['name']} ist nicht vollständig eingerichtet")
    if (dst.get("tls_mode") or "fingerprint") == "none":
        raise ValueError(f"Umgebung {dst['name']} prüft das Zertifikat nicht – für einen Umzug, bei dem ihr "
                         "API-Token weitergegeben wird, erst Fingerprint oder CA hinterlegen")
    storage, bridge = (storage or "").strip(), (bridge or "").strip()
    if not storage or not bridge:
        raise ValueError("Ziel-Storage und Ziel-Bridge angeben")
    client = client or proxmox.ProxmoxClient(src, timeout=60)
    dst_client = dst_client or proxmox.ProxmoxClient(dst, timeout=60)
    proxmox.locate(db, vm, client)
    addresses = node_addresses(dst)
    target_node = (target_node or "").strip() or next(iter(addresses), "")
    if target_node not in addresses:
        known = ", ".join(sorted(addresses)) or "keiner erreichbar"
        raise ValueError(f"Für Node „{target_node}“ ist in der Umgebung {dst['name']} keine erreichbare Node-Adresse "
                         f"hinterlegt (bekannt: {known}). Die VM landet auf dem Node, dessen Adresse der Quell-Cluster "
                         "anspricht – Adresse dieses Nodes dort unter „Weitere Node-Adressen“ eintragen.")
    host, port, fingerprint = addresses[target_node]
    used = {int(r["vmid"]) for r in dst_client.resources()}
    owner = ("move", dst["id"], int(vm["vmid"]), vm["cluster_id"])
    dst_vmid = int(vm["vmid"]) if int(vm["vmid"]) not in used else proxmox.allocate_vmid(dst_client, dst["id"], owner, db)
    kind = vm.get("kind") or "qemu"
    live = vm.get("status") == "running"
    options = {"target-storage": storage, "target-bridge": bridge, "target-vmid": dst_vmid,
               "delete": 1 if delete_source else 0}
    if kind == "qemu":
        options["online"] = 1 if live else 0
    elif live:
        options["restart"] = 1
    endpoint = (f"apitoken=PVEAPIToken={dst['token_id']}={dst['token_secret']},host={host},port={port},"
                f"fingerprint={fingerprint}")
    move_id = _record(db, vm, "cluster", dst["id"], dst_vmid, target_node, dict(options, host=host, port=port), user)
    try:
        upid = client.request("POST", f"/nodes/{quote(vm['node'])}/{kind}/{int(vm['vmid'])}/remote_migrate",
                              dict(options, **{"target-endpoint": endpoint}))
    except proxmox.ProxmoxError as e:
        proxmox.release_vmids(owner, db)
        _finish(db, move_id, False, f"Proxmox hat den Umzug abgelehnt: {e}")
        raise

    def work():
        try:
            client.wait_task(vm["node"], upid, timeout=TIMEOUT)
        except proxmox.ProxmoxError as e:
            _finish(db, move_id, False, f"Umzug nach {dst['name']} fehlgeschlagen: {e}")
            return
        finally:
            proxmox.release_vmids(owner, db)
        # Status „Abgleich“: der Abgleich danach trennt so die stehengebliebene Quell-VM schon vom Host
        db.execute("UPDATE vm_moves SET status = 'Abgleich' WHERE id = ?", (move_id,))
        _after_cluster_move(db, vm, dst, dst_vmid, target_node, delete_source)
        _finish(db, move_id, True, f"{src['name']}/{vm['vmid']} → {dst['name']}/{dst_vmid} auf {target_node}"
                + ("" if delete_source else f" – Quell-VM bleibt ausgeschaltet in {src['name']} stehen"))
    if wait:
        work()
    else:
        _run(work)
    return move_id


def _after_cluster_move(db: Database, vm: dict, dst: dict, dst_vmid: int, dst_node: str, deleted: bool) -> None:
    """Bauplan und Sicherungspläne auf die VM in der Ziel-Umgebung umstellen, dann beide Umgebungen abgleichen."""
    from . import vms
    src_key, dst_key = f"{vm['cluster_id']}/{vm['vmid']}", f"{dst['id']}/{dst_vmid}"
    for p in db.query("SELECT id, plan_json FROM host_plans WHERE method = 'proxmox'"):
        plan = json.loads(p["plan_json"])
        px = plan.get("proxmox") or {}
        if px.get("cluster") == vm["cluster_id"] and int(px.get("vmid") or 0) == int(vm["vmid"]):
            px.update(cluster=dst["id"], vmid=dst_vmid, node=dst_node)
            db.execute("UPDATE host_plans SET plan_json = ? WHERE id = ?", (json.dumps(plan), p["id"]))
            db.plan_log(p["id"], f"VM in Umgebung {dst['name']} verschoben (VM {dst_vmid} auf {dst_node})")
    for pol in db.query("SELECT id, target FROM vm_policies WHERE target LIKE 'vms:%'"):
        items = [x.strip() for x in pol["target"][4:].split(",")]
        if src_key in items:
            new = "vms:" + ",".join(dst_key if x == src_key else x for x in items)
            db.execute("UPDATE vm_policies SET target = ? WHERE id = ?", (new, pol["id"]))
    if deleted:
        db.execute("DELETE FROM proxmox_vms WHERE cluster_id = ? AND vmid = ?", (vm["cluster_id"], vm["vmid"]))
    for cid in (vm["cluster_id"], dst["id"]):
        cluster = proxmox.get_cluster(db, cid)
        try:
            vms.sync_cluster(db, cluster)
        except proxmox.ProxmoxError as e:
            log.info("Abgleich nach Umzug (%s): %s", cluster["name"], e)
