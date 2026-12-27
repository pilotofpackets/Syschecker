"""Proxmox selbst überwachen: Nodes, Storages (mit Prognose), ZFS, Ceph, Quorum, Zertifikate, Updates der Nodes.

Alle 5 Minuten (und auf Knopfdruck) liest syschecker je Umgebung über die Proxmox-API – nur lesend:
- ``/nodes`` und ``/nodes/{node}/status``: online, CPU, RAM, Last, Laufzeit, PVE-/Kernel-Version
- ``/nodes/{node}/apt/update``: ausstehende Updates des Nodes (Liste von Proxmox, kein Refresh)
- ``/nodes/{node}/certificates/info``: Zertifikate (Ablaufdatum)
- ``/nodes/{node}/disks/zfs``: ZFS-Pools (Zustand, Belegung)
- ``/nodes/{node}/disks/list``: Festplatten mit SMART-Ergebnis und Abnutzung (SSD/NVMe)
- ``/cluster/resources?type=storage``: alle Storages inkl. Proxmox Backup Server (Belegung, verfügbar?)
- ``/cluster/ceph/status``: Ceph-Zustand (nur wenn Ceph eingerichtet ist)
- ``/cluster/status``: Quorum

Daraus entstehen Probleme mit stabilem Schlüssel; neue und behobene Probleme werden gemeldet
(Ereignisse „proxmox_problem“ / „proxmox_ok“). Storage-Belegung wird stündlich mitgeschrieben und wie bei den
Host-Festplatten hochgerechnet („voll in etwa N Tagen“).
"""

from __future__ import annotations

import json
import logging
import re
import threading
import time
from urllib.parse import quote

from . import forecast, proxmox
from .db import Database
from .plural import count as pl_count

log = logging.getLogger("syschecker.pvemon")
CHECK_EVERY = 300
DEFAULTS = {"enabled": True, "storage_warn": 85, "storage_crit": 95, "forecast_days": 14, "cert_days": 30,
            "mem_warn": 95, "load_factor": 2.0, "wear_warn": 80, "wear_crit": 95}
SEVERITY_ORDER = {"critical": 0, "warning": 1, "info": 2}
notifier = None                         # wird in main.py gesetzt
_last = {"run": 0.0}
_lock = threading.Lock()


def config(db: Database) -> dict:
    cfg = dict(DEFAULTS)
    try:
        cfg.update(json.loads(db.get_setting("pve_health") or "{}"))
    except ValueError:
        pass
    return cfg


def save_config(db: Database, data: dict) -> dict:
    cfg = config(db)
    if "enabled" in data:
        cfg["enabled"] = str(data["enabled"]).lower() not in ("", "0", "false", "no", "none")
    for key, low, high, kind in (("storage_warn", 50, 99, int), ("storage_crit", 51, 100, int),
                                 ("forecast_days", 0, 365, int), ("cert_days", 1, 365, int),
                                 ("mem_warn", 50, 100, int), ("load_factor", 0.5, 20, float),
                                 ("wear_warn", 10, 99, int), ("wear_crit", 11, 100, int)):
        if key in data and str(data[key]).strip() != "":
            try:
                value = kind(str(data[key]).replace(",", "."))
            except ValueError:
                raise ValueError(f"{key}: Zahl erwartet")
            if not low <= value <= high:
                raise ValueError(f"{key}: {low}–{high}")
            cfg[key] = value
    if cfg["storage_crit"] <= cfg["storage_warn"]:
        raise ValueError("Storage: kritisch muss über Warnung liegen")
    if cfg["wear_crit"] <= cfg["wear_warn"]:
        raise ValueError("Abnutzung: kritisch muss über Warnung liegen")
    db.set_setting("pve_health", json.dumps(cfg))
    return cfg


# --------------------------------------------------------------------------
# Abfrage
# --------------------------------------------------------------------------

def _try(fn, default=None):
    try:
        return fn()
    except proxmox.ProxmoxError:
        return default


_KERNEL_PKG = re.compile(r"^(proxmox-kernel-|pve-kernel-|linux-image-)")


def _update(u: dict) -> dict:
    """Ein ausstehendes Update eines Nodes (aus ``apt/update``) – nur zur Anzeige. ``kind``: kernel (danach Neustart
    des Nodes), qemu (laufende VMs nutzen die neue Version erst nach Neustart oder Migration), pve (Proxmox-Paket),
    other."""
    pkg = str(u.get("Package") or "")[:100]
    origin = str(u.get("Origin") or "")[:40]
    kind = ("kernel" if _KERNEL_PKG.match(pkg) else "qemu" if pkg == "pve-qemu-kvm"
            else "pve" if origin.lower() == "proxmox" else "other")
    return {"package": pkg, "old": str(u.get("OldVersion") or "")[:60], "new": str(u.get("Version") or "")[:60],
            "origin": origin, "kind": kind}


def _disk(node: str, d: dict) -> dict:
    """Platte aus /disks/list. Proxmox meldet bei SSD/NVMe „wearout“ als verbleibende Lebensdauer in Prozent
    (100 = neu); syschecker zeigt wie die Proxmox-Oberfläche die Abnutzung (100 - wearout)."""
    try:
        left = int(d.get("wearout"))
    except (TypeError, ValueError):
        left = None
    health = str(d.get("health") or "").upper()
    return {"node": node, "dev": str(d.get("devpath") or ""), "model": str(d.get("model") or "")[:80],
            "serial": str(d.get("serial") or "")[:60], "size": int(d.get("size") or 0),
            "type": str(d.get("type") or ""), "health": health if health not in ("", "N/A") else "UNKNOWN",
            "used": None if left is None or not 0 <= left <= 100 else 100 - left, "used_by": str(d.get("used") or "")}


def collect(client) -> dict:
    """Rohdaten einer Umgebung (nur lesende Aufrufe)."""
    data: dict = {"nodes": [], "storages": [], "zfs": [], "disks": [], "ceph": None, "quorum": None, "templates": []}
    for n in client.request("GET", "/nodes") or []:
        name = str(n.get("node") or "")
        node = {"node": name, "online": n.get("status") == "online", "cpu": float(n.get("cpu") or 0),
                "maxcpu": int(n.get("maxcpu") or 0), "mem": int(n.get("mem") or 0), "maxmem": int(n.get("maxmem") or 0),
                "uptime": int(n.get("uptime") or 0), "load": None, "pve_version": "", "kernel": "", "updates": None,
                "certs": []}
        if node["online"]:
            st = _try(lambda: client.request("GET", f"/nodes/{quote(name)}/status"), {}) or {}
            try:
                node["load"] = float((st.get("loadavg") or [None])[0])
            except (TypeError, ValueError):
                node["load"] = None
            node["pve_version"] = str(st.get("pveversion") or "")
            node["kernel"] = " ".join(str(st.get("kversion") or "").split(" ")[:3])
            mem = st.get("memory") or {}
            if mem.get("total"):
                node["mem"], node["maxmem"] = int(mem.get("used") or 0), int(mem["total"])
            swap = st.get("swap") or {}
            node["swap"], node["maxswap"] = int(swap.get("used") or 0), int(swap.get("total") or 0)
            upd = _try(lambda: client.request("GET", f"/nodes/{quote(name)}/apt/update"))
            node["updates"] = len(upd) if isinstance(upd, list) else None
            items = sorted((_update(u) for u in upd if isinstance(u, dict)), key=lambda u: (
                ("kernel", "qemu", "pve", "other").index(u["kind"]), u["package"])) if isinstance(upd, list) else []
            node["update_list"] = items[:300]
            node["update_kernel"] = any(u["kind"] == "kernel" for u in items)
            node["update_qemu"] = any(u["kind"] == "qemu" for u in items)
            certs = _try(lambda: client.request("GET", f"/nodes/{quote(name)}/certificates/info"), []) or []
            node["certs"] = [{"filename": str(c.get("filename") or ""), "subject": str(c.get("subject") or "")[:200],
                              "notafter": int(c.get("notafter") or 0)} for c in certs if c.get("notafter")]
            for d in _try(lambda: client.request("GET", f"/nodes/{quote(name)}/disks/list"), []) or []:
                data["disks"].append(_disk(name, d))
            for z in _try(lambda: client.request("GET", f"/nodes/{quote(name)}/disks/zfs"), []) or []:
                data["zfs"].append({"node": name, "name": str(z.get("name") or ""), "health": str(z.get("health") or ""),
                                    "size": int(z.get("size") or 0), "alloc": int(z.get("alloc") or 0)})
        data["nodes"].append(node)
    seen = set()
    for s in client.request("GET", "/cluster/resources?type=storage") or []:
        if s.get("type") not in (None, "storage"):
            continue
        key = s.get("storage") if s.get("shared") else f"{s.get('node')}/{s.get('storage')}"
        if key in seen:                         # gemeinsamer Storage erscheint je Node einmal
            continue
        seen.add(key)
        st = {"storage": str(s.get("storage") or ""), "node": str(s.get("node") or ""),
              "type": str(s.get("plugintype") or ""), "shared": bool(s.get("shared")),
              "active": s.get("status") == "available", "used": int(s.get("disk") or 0),
              "total": int(s.get("maxdisk") or 0), "content": str(s.get("content") or "")}
        if st["active"] and st["type"] in _FILE_TYPES and "backup" in st["content"].split(","):
            # Verzeichnis-Storages melden die Belegung des ganzen Dateisystems – darum zusätzlich, was an
            # Sicherungen wirklich darin liegt (nur lesend)
            items = _try(lambda: client.request(
                "GET", f"/nodes/{quote(st['node'])}/storage/{quote(st['storage'])}/content?content=backup"))
            if isinstance(items, list):
                st["backup_count"] = len(items)
                st["backup_bytes"] = sum(int(i.get("size") or 0) for i in items if isinstance(i, dict))
        data["storages"].append(st)
    mark_same_fs(data["storages"])
    # Templates: kaputte (ohne Systemplatte bzw. Cloud-Init-Laufwerk) früh melden, nicht erst beim Klonen
    data["templates"] = []
    machines = _try(lambda: client.request("GET", "/cluster/resources?type=vm"), []) or []
    for node in data["nodes"]:                     # so viel RAM dürfen die laufenden VMs und Container zusammen nutzen
        node["mem_assigned"] = sum(int(r.get("maxmem") or 0) for r in machines
                                   if r.get("node") == node["node"] and r.get("status") == "running")
    for r in machines:
        if not r.get("template") or r.get("type") not in (None, "qemu"):
            continue
        vmid, node = int(r.get("vmid") or 0), str(r.get("node") or "")
        tcfg = _try(lambda: client.request("GET", f"/nodes/{quote(node)}/qemu/{vmid}/config"))
        data["templates"].append({"vmid": vmid, "name": str(r.get("name") or ""), "node": node,
                                  "problem": proxmox.template_problem(vmid, tcfg) if isinstance(tcfg, dict) else None})
    ceph = _try(lambda: client.request("GET", "/cluster/ceph/status"))
    if isinstance(ceph, dict) and ceph.get("health"):
        h = ceph["health"]
        data["ceph"] = {"status": str(h.get("status") or ""),
                        "checks": [f"{k}: {(v.get('summary') or {}).get('message', '')}"
                                   for k, v in (h.get("checks") or {}).items()][:20]}
    cl = _try(lambda: client.request("GET", "/cluster/status"), []) or []
    cluster = next((e for e in cl if e.get("type") == "cluster"), None)
    if cluster:
        data["quorum"] = {"name": str(cluster.get("name") or ""), "quorate": bool(cluster.get("quorate")),
                          "nodes": int(cluster.get("nodes") or 0)}
    return data


_FILE_TYPES = {"dir", "btrfs", "nfs", "cifs", "cephfs", "glusterfs"}
_LOCAL_FS_TYPES = {"dir", "btrfs"}


def mark_same_fs(storages: list[dict]) -> None:
    """Lokale Verzeichnis-Storages eines Nodes, die auf demselben Dateisystem liegen (z. B. ``cloud-backup`` unter
    ``/var/lib/vz`` neben ``local``), zeigen bei Proxmox dieselbe Belegung – die des ganzen Dateisystems. Erkennbar an
    gleicher Größe und gleicher Belegung. Der Hauptspeicher (``local``, sonst der alphabetisch erste) bleibt, die
    anderen bekommen ``same_fs`` = sein Name: keine doppelten Warnungen, in der Anzeige ein Hinweis."""
    groups: dict[tuple, list[dict]] = {}
    for s in storages:
        s.pop("same_fs", None)
        if s.get("shared") or s.get("type") not in _LOCAL_FS_TYPES or not s.get("active") or not s.get("total"):
            continue
        groups.setdefault((s["node"], s["total"]), []).append(s)
    for members in groups.values():
        names = sorted(m["storage"] for m in members)
        if len(names) < 2:
            continue
        primary = next(m for m in members if m["storage"] == ("local" if "local" in names else names[0]))
        for m in members:
            # gleiche Größe allein kann Zufall sein (zwei gleiche Platten) – die Belegung muss auch passen
            if m is not primary and abs(m["used"] - primary["used"]) <= m["total"] * 0.005:
                m["same_fs"] = primary["storage"]


def gib(n: float) -> str:
    return f"{n / 1024 ** 3:.0f} GB"


def evaluate(data: dict, cfg: dict, forecasts: dict | None = None, at: float | None = None) -> list[dict]:
    """Rohdaten -> Probleme [{key, severity, message}] (stabile Schlüssel für Meldungen)."""
    at = at or time.time()
    issues: list[dict] = []

    def add(key, severity, message):
        issues.append({"key": key, "severity": severity, "message": message})
    for n in data.get("nodes") or []:
        name = n["node"]
        if not n["online"]:
            add(f"node:{name}:offline", "critical", f"Node {name} ist offline")
            continue
        if n["maxmem"] and n["mem"] / n["maxmem"] * 100 >= cfg["mem_warn"]:
            add(f"node:{name}:mem", "warning", f"Node {name}: Arbeitsspeicher zu {n['mem'] / n['maxmem'] * 100:.0f} % belegt")
        over = n["maxmem"] and (n.get("mem_assigned") or 0) > n["maxmem"]
        if over:                                    # mehr versprochen als da ist: Linux beendet im Ernstfall eine VM
            full = n.get("maxswap") and n["swap"] >= n["maxswap"] * 0.9
            add(f"node:{name}:overbooked", "critical" if full else "warning",
                f"Node {name}: Arbeitsspeicher überbucht – laufende VMs dürfen zusammen {gib(n['mem_assigned'])} nutzen, "
                f"vorhanden sind {gib(n['maxmem'])}" + (", und der Swap ist voll: Linux kann jederzeit eine VM beenden"
                                                        if full else ""))
        if n.get("load") is not None and n["maxcpu"] and n["load"] > n["maxcpu"] * cfg["load_factor"]:
            add(f"node:{name}:load", "warning", f"Node {name}: hohe Last {n['load']:.1f} bei {n['maxcpu']} CPUs")
        if n.get("updates"):
            add(f"node:{name}:updates", "info", f"Node {name}: {pl_count(n['updates'], 'Update|Updates')} verfügbar"
                + (" – mit neuem Kernel, danach ist ein Neustart des Nodes nötig" if n.get("update_kernel") else ""))
        for c in n.get("certs") or []:
            days = (c["notafter"] - at) / 86400
            if days < cfg["cert_days"]:
                sev = "critical" if days < 7 else "warning"
                text = "abgelaufen" if days < 0 else f"läuft in {pl_count(format(days, '.0f'), 'Tag|Tagen')} ab"
                add(f"node:{name}:cert:{c['filename']}", sev, f"Node {name}: Zertifikat {c['filename']} {text}")
    for s in data.get("storages") or []:
        label = s["storage"] if s["shared"] else f"{s['storage']} auf {s['node']}"
        key = f"storage:{s['storage'] if s['shared'] else s['node'] + '/' + s['storage']}"
        if not s["active"]:
            add(key + ":down", "critical", f"Storage {label} ist nicht verfügbar")
            continue
        if not s["total"] or s.get("same_fs"):     # gleiche Platte wie ein anderer Storage: dort gemeldet
            continue
        pct = s["used"] / s["total"] * 100
        if pct >= cfg["storage_crit"]:
            add(key + ":full", "critical", f"Storage {label} zu {pct:.0f} % belegt")
        elif pct >= cfg["storage_warn"]:
            add(key + ":full", "warning", f"Storage {label} zu {pct:.0f} % belegt")
        f = (forecasts or {}).get(key[len("storage:"):])
        if f and f.get("days") is not None and cfg["forecast_days"] and f["days"] <= cfg["forecast_days"]:
            add(key + ":forecast", "warning", f"Storage {label} ist voraussichtlich in {pl_count(format(f['days'], '.0f'), 'Tag|Tagen')} voll")
    for d in data.get("disks") or []:
        key = f"disk:{d['node']}/{d['serial'] or d['dev']}"
        label = f"Platte {d['dev']} ({d['model'] or d['type']}) auf {d['node']}"
        if d["health"] in ("FAILED", "FAILING"):
            add(key, "critical", f"{label}: SMART meldet einen Fehler – Platte bald tauschen")
        if d["used"] is not None and d["used"] >= cfg.get("wear_crit", 95):
            add(key + ":wear", "critical", f"{label}: zu {d['used']} % abgenutzt – tauschen")
        elif d["used"] is not None and d["used"] >= cfg.get("wear_warn", 80):
            add(key + ":wear", "warning", f"{label}: zu {d['used']} % abgenutzt – Ersatz einplanen")
    for z in data.get("zfs") or []:
        if z["health"].upper() != "ONLINE":
            add(f"zfs:{z['node']}/{z['name']}", "critical", f"ZFS-Pool {z['name']} auf {z['node']}: {z['health']}")
    ceph = data.get("ceph")
    if ceph and ceph["status"] != "HEALTH_OK":
        sev = "critical" if ceph["status"] == "HEALTH_ERR" else "warning"
        add("ceph", sev, f"Ceph: {ceph['status']}" + (f" – {ceph['checks'][0]}" if ceph.get("checks") else ""))
    for t in data.get("templates") or []:
        if t.get("problem"):
            what = ("keine Systemplatte – VMs daraus booten nicht" if "keine Systemplatte" in t["problem"]
                    else "kein Cloud-Init-Laufwerk – VMs daraus bekommen keinen Agent")
            add(f"template:{t['vmid']}", "warning", f"Template {t['vmid']} ({t['name']}) auf {t['node']}: {what}")
    q = data.get("quorum")
    if q and not q["quorate"]:
        add("quorum", "critical", f"Cluster {q['name']} hat kein Quorum")
    issues.sort(key=lambda i: (SEVERITY_ORDER[i["severity"]], i["message"]))
    return issues


# --------------------------------------------------------------------------
# Ablauf, Verlauf, Meldungen
# --------------------------------------------------------------------------

def _record_storage(db: Database, cluster_id: int, storages: list[dict], at: float) -> None:
    last = {r["storage"]: r["ts"] for r in db.query(
        "SELECT storage, MAX(ts) AS ts FROM pve_storage_samples WHERE cluster_id = ? GROUP BY storage", (cluster_id,))}
    for s in storages:
        key = s["storage"] if s["shared"] else f"{s['node']}/{s['storage']}"
        if s["active"] and s["total"] and at - (last.get(key) or 0) >= forecast.SAMPLE_EVERY:
            db.execute("INSERT OR REPLACE INTO pve_storage_samples(cluster_id, storage, ts, used, total) "
                       "VALUES(?, ?, ?, ?, ?)", (cluster_id, key, int(at), s["used"], s["total"]))
    db.execute("DELETE FROM pve_storage_samples WHERE ts < ?", (int(at) - forecast.KEEP_DAYS * 86400,))


def storage_forecasts(db: Database, cluster_id: int, at: float | None = None) -> dict:
    since = int((at or time.time()) - forecast.WINDOW_DAYS * 86400)
    by: dict[str, list] = {}
    for r in db.query("SELECT storage, ts, used, total FROM pve_storage_samples WHERE cluster_id = ? AND ts >= ? "
                      "ORDER BY ts", (cluster_id, since)):
        by.setdefault(r["storage"], []).append((r["ts"], r["used"], r["total"]))
    out = {}
    for key, samples in by.items():
        f = forecast.forecast(samples)
        if f:
            out[key] = f
    return out


def check_cluster(db: Database, cluster: dict, client=None, at: float | None = None) -> dict:
    """Eine Umgebung prüfen, speichern, Änderungen melden. -> {data, issues, error}"""
    at = at or time.time()
    cfg = config(db)
    prev = db.one("SELECT issues_json FROM pve_health WHERE cluster_id = ?", (cluster["id"],))
    prev_issues = {i["key"]: i for i in json.loads((prev or {}).get("issues_json") or "[]")}
    try:
        client = client or proxmox.ProxmoxClient(cluster, timeout=20)
        data = collect(client)
        error = ""
    except (proxmox.ProxmoxError, OSError) as e:
        data, error = {"nodes": [], "storages": [], "zfs": [], "ceph": None, "quorum": None}, str(e)[:300]
    if not error:
        _record_storage(db, cluster["id"], data["storages"], at)
    issues = evaluate(data, cfg, storage_forecasts(db, cluster["id"], at), at) if not error else \
        [{"key": "api", "severity": "critical", "message": f"Proxmox-API nicht erreichbar: {error}"}]
    db.execute("INSERT OR REPLACE INTO pve_health(cluster_id, data_json, issues_json, checked_at, error) "
               "VALUES(?, ?, ?, ?, ?)", (cluster["id"], json.dumps(data), json.dumps(issues), int(at), error))
    if notifier and prev is not None:          # beim allerersten Lauf nicht mit Altlasten fluten
        now_keys = {i["key"]: i for i in issues if i["severity"] != "info"}
        for key, i in now_keys.items():
            if key not in prev_issues or prev_issues[key]["severity"] != i["severity"]:
                notifier.emit("proxmox_problem", f"Proxmox {cluster['name']}: {i['message']}",
                              "Details: Proxmox → Zustand")
        for key, i in prev_issues.items():
            if i["severity"] != "info" and key not in now_keys:
                notifier.emit("proxmox_ok", f"Proxmox {cluster['name']}: behoben – {i['message']}")
    return {"data": data, "issues": issues, "error": error}


def check_all(db: Database) -> dict:
    """Alle Proxmox-Umgebungen und Backup Server (PBS) prüfen."""
    from . import pbs
    out = {}
    for c in proxmox.list_clusters(db):
        if proxmox.configured(c):
            out[c["name"]] = check_cluster(db, c)
    for name, r in pbs.check_all(db).items():
        out[f"PBS {name}"] = r
    return out


def overview(db: Database) -> list[dict]:
    """Gespeicherter Zustand aller Umgebungen für Seite und API."""
    rows = {r["cluster_id"]: r for r in db.query("SELECT * FROM pve_health")}
    out = []
    for c in proxmox.list_clusters(db):
        r = rows.get(c["id"])
        data = json.loads(r["data_json"]) if r else None
        fc = storage_forecasts(db, c["id"]) if r else {}
        if data:
            for s in data["storages"]:
                key = s["storage"] if s["shared"] else f"{s['node']}/{s['storage']}"
                s["pct"] = round(s["used"] / s["total"] * 100, 1) if s["total"] else None
                s["forecast_days"] = (fc.get(key) or {}).get("days")
            mark_same_fs(data["storages"])      # auch für Stände, die vor dieser Erkennung gespeichert wurden
            primary = {(s["node"], s["storage"]): s for s in data["storages"]}
            for s in data["storages"]:
                if s.get("same_fs") and (s["node"], s["same_fs"]) in primary:
                    s["forecast_days"] = primary[(s["node"], s["same_fs"])]["forecast_days"]
            # nicht verfügbare zuerst, dann die vollsten
            data["storages"].sort(key=lambda s: (s["active"], -(s["pct"] or 0)))
        # Zweck (Produktion/Test/Entwicklung) auch für Betrachter – /proxmox/clusters ist nur für Admins
        node_stages = {n["node"]: proxmox.stage_of(c, n["node"]) for n in (data or {}).get("nodes") or []
                       if n.get("node")}
        out.append({"cluster_id": c["id"], "name": c["name"], "configured": proxmox.configured(c),
                    "stage": proxmox.stage_of(c), "node_stages": node_stages,
                    "checked_at": r["checked_at"] if r else None, "error": r["error"] if r else "",
                    "data": data, "issues": json.loads(r["issues_json"]) if r else []})
    return out


def template_problems(db: Database, cluster_id: int | None = None) -> dict[int, str]:
    """Kaputte Templates aus der letzten Überwachung (ohne neuen Proxmox-Aufruf): {vmid: Problem}."""
    out: dict[int, str] = {}
    q = "SELECT data_json FROM pve_health" + (" WHERE cluster_id = ?" if cluster_id else "")
    for r in db.query(q, (cluster_id,) if cluster_id else ()):
        for t in (json.loads(r["data_json"] or "{}") or {}).get("templates") or []:
            if t.get("problem"):
                out[int(t["vmid"])] = t["problem"]
    return out


def problem_count(db: Database) -> int:
    from . import pbs
    n = pbs.problem_count(db)
    for r in db.query("SELECT issues_json FROM pve_health"):
        n += sum(1 for i in json.loads(r["issues_json"] or "[]") if i["severity"] != "info")
    return n


def scheduled_task(db: Database):
    def tick(now_ts: float) -> None:
        if now_ts - _last["run"] < CHECK_EVERY or not config(db)["enabled"] or \
                not (proxmox.list_clusters(db) or db.one("SELECT 1 FROM pbs_servers")):
            return
        _last["run"] = now_ts

        def run():
            if not _lock.acquire(blocking=False):
                return
            try:
                check_all(db)
            except Exception:  # noqa: BLE001
                log.exception("Proxmox-Überwachung")
            finally:
                _lock.release()
        threading.Thread(target=run, name="proxmox-health", daemon=True).start()
    return tick

