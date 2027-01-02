"""Web-Oberfläche: Proxmox-Umgebungen (mehrere Cluster/Standorte)."""

from __future__ import annotations

import json
import time

from fastapi import APIRouter, Depends, Form, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse

from . import catalog, proxmox, restore, safety, teams, vmmove, vms
from .db import Database
from .deps import get_db, require_web_user, web_role
from .provisioning import base_url, ca_pem
from .security import local_path
from .web import redirect, render, templates
from .plural import count as pl_count

router = APIRouter(include_in_schema=False)
# Zustand einer VM (Proxmox bzw. Zwischenstand nach einer Aktion bis zum nächsten Abgleich) -> (Text, Farbe)
VM_STATUS = {"running": ("läuft", "ok"), "stopped": ("aus", "crit"), "paused": ("pausiert", "warn"),
             "suspended": ("angehalten", "warn"), "shutting_down": ("fährt herunter", "warn"),
             "wird heruntergefahren": ("fährt herunter", "warn")}
templates.env.globals.update(STAGES=proxmox.STAGES, VM_STATUS=VM_STATUS)


@router.get("/proxmox/choices")
def proxmox_choices(cluster: int = 0, user: str = Depends(web_role("operator")), db: Database = Depends(get_db)):
    c = proxmox.choices(db, cluster or None)
    return JSONResponse({"nodes": c["nodes"], "templates": c["templates"], "bridges": c["bridges"],
                         "storages": c["storages"], "error": c["error"], "default_node": c["cfg"].get("node"),
                         "default_bridge": c["cfg"].get("bridge"), "default_storage": c["cfg"].get("storage"), "stage": c["stage"], "node_stages": c["node_stages"]})


@router.get("/settings/proxmox", response_class=HTMLResponse)
def proxmox_settings(request: Request, cluster: str = "", test: str = "", user: str = Depends(web_role("admin")),
                     db: Database = Depends(get_db)):
    """Übersicht (Karten je Umgebung, Sicherheitsnetz, Einrichtung) bzw. mit ?cluster= die Seite einer Umgebung."""
    clusters = proxmox.list_clusters(db)
    if not cluster and not test and clusters:
        sync_errors = {c["id"]: db.get_setting(f"pve_sync_error_{c['id']}") or "" for c in clusters}
        return render(request, "proxmox.html", clusters=clusters, sync_errors=sync_errors,
                      last_sync=int(db.get_setting("pve_last_sync") or 0), safety=safety.config(db))
    if cluster == "new" or not clusters:
        cfg = dict(proxmox.DEFAULT_CONFIG, id=None, name="" if clusters else "Standard")
    else:
        cfg = proxmox.get_cluster(db, int(cluster) if cluster.isdigit() else None)
        if cfg is None:
            raise HTTPException(status_code=404)
    info, version = None, ""
    if test and cfg.get("id") and proxmox.configured(cfg):
        info, version = proxmox.check_connection(db, cfg)
    return render(request, "proxmox_cluster.html", cfg=cfg, clusters=clusters, info=info, pve_version=version)


@router.get("/settings/proxmox/safety", response_class=HTMLResponse)
def proxmox_safety_page(request: Request, user: str = Depends(web_role("admin")), db: Database = Depends(get_db)):
    from . import updateguard
    return render(request, "proxmox_safety.html", safety=safety.config(db), ON_ERROR=safety.ON_ERROR,
                  guards=updateguard.recent(db, limit=30))


@router.get("/settings/proxmox/setup", response_class=HTMLResponse)
def proxmox_setup_page(request: Request, cluster: int = 0, node: str = "", image: str = "", storage: str = "",
                       bridge: str = "", vmid: int = 0, name: str = "", url: str = "",
                       user: str = Depends(web_role("admin")), db: Database = Depends(get_db)):
    """Einmalige Einrichtung in Proxmox: Firstboot-Snippet und Cloud-Image-Template. Die Befehle für das Template
    entstehen für die gewählte Umgebung: Nodes, Storages und Bridges kommen aus Proxmox, die VMID wird gegen die im
    Cluster belegten IDs geprüft."""
    from . import cloudimages
    clusters = proxmox.list_clusters(db)
    cfg = next((c for c in clusters if c["id"] == cluster), clusters[0] if clusters else dict(proxmox.DEFAULT_CONFIG))
    image = image if image in cloudimages.IMAGES or (image == "custom" and url) else cloudimages.DEFAULT
    gen = {"cluster": cfg.get("id") or 0, "node": node, "image": image, "storage": storage, "bridge": bridge,
           "vmid": vmid or 0, "name": name, "url": url, "nodes": [], "storages": [], "bridges": [], "templates": [],
           "taken": None, "error": "", "commands": [], "live": False}
    used: set[int] = set()
    names: dict[int, str] = {}
    if clusters and proxmox.configured(cfg):
        try:
            client = proxmox.ProxmoxClient(cfg, timeout=10)
            gen["nodes"] = client.nodes()
            gen["node"] = node if node in gen["nodes"] else (cfg.get("node") if cfg.get("node") in gen["nodes"]
                                                             else (gen["nodes"][0] if gen["nodes"] else ""))
            if gen["node"]:
                gen["storages"] = client.storages(gen["node"])
                gen["bridges"] = client.bridges(gen["node"])
            res = client.resources()
            used = {int(r["vmid"]) for r in res}
            names = {int(r["vmid"]): r.get("name", "") for r in res}
            gen["templates"] = sorted(({"vmid": int(r["vmid"]), "name": r.get("name", ""), "node": r.get("node", "")}
                                       for r in res if r.get("template")), key=lambda t: t["vmid"])
            for t in gen["templates"]:                       # kaputte Templates gleich hier zeigen
                t["problem"] = proxmox.check_template(client, t["node"], t["vmid"])
            gen["live"] = True
        except proxmox.ProxmoxError as e:
            gen["error"] = str(e)
    if not gen["storage"] or (gen["storages"] and gen["storage"] not in gen["storages"]):
        gen["storage"] = (cfg.get("storage") if cfg.get("storage") in gen["storages"] else
                          (gen["storages"][0] if gen["storages"] else (cfg.get("storage") or "local-lvm")))
    if not gen["bridge"] or (gen["bridges"] and gen["bridge"] not in gen["bridges"]):
        gen["bridge"] = (cfg.get("bridge") if cfg.get("bridge") in gen["bridges"] else
                         (gen["bridges"][0] if gen["bridges"] else (cfg.get("bridge") or "vmbr0")))
    if vmid and vmid in used:
        gen["taken"] = {"vmid": vmid, "name": names.get(vmid, "")}
    gen["vmid"] = cloudimages.free_vmid(used, vmid or None)
    try:
        gen["commands"] = cloudimages.commands(image if image != "custom" else "", gen["vmid"], gen["storage"],
                                               gen["bridge"], name, url if image == "custom" else "")
    except ValueError as e:
        gen["error"] = gen["error"] or str(e)
        gen["commands"] = cloudimages.commands(cloudimages.DEFAULT, gen["vmid"], "local-lvm", "vmbr0")
    return render(request, "proxmox_setup.html", cfg=cfg, clusters=clusters, gen=gen, IMAGES=cloudimages.IMAGES,
                  snippet=proxmox.firstboot_snippet(base_url(request), ca_pem(request)))


@router.post("/settings/proxmox/safety")
async def proxmox_safety_save(request: Request, user: str = Depends(web_role("admin")),
                              db: Database = Depends(get_db)):
    form = dict(await request.form())
    try:
        cfg = safety.save_config(db, form)
    except ValueError as e:
        return redirect("/settings/proxmox/safety", err=str(e))
    db.audit(user, "proxmox.safety", json.dumps(cfg))
    return redirect("/settings/proxmox/safety", msg="Sicherheitsnetz gespeichert")


@router.post("/settings/proxmox")
async def proxmox_save(request: Request, user: str = Depends(web_role("admin")), db: Database = Depends(get_db)):
    form = await request.form()
    cid = int(form.get("cluster_id") or 0) or None
    back = f"/settings/proxmox?cluster={cid or 'new'}"
    try:
        cfg = proxmox.cluster_from_form(db, form, cid)
    except (ValueError, proxmox.ProxmoxError) as e:
        return redirect(back, err=str(e))
    cid = proxmox.save_cluster(db, cfg, cid)
    db.audit(user, "proxmox.config", f"{cfg['name']}: {cfg['url']}")
    if cfg.get("_fingerprint_errors"):
        return redirect(f"/settings/proxmox?cluster={cid}&test=1",
                        err="Gespeichert, aber nicht von allen Node-Adressen ein Fingerprint: "
                            + "; ".join(cfg["_fingerprint_errors"]))
    return redirect(f"/settings/proxmox?cluster={cid}&test=1", msg="Gespeichert – Verbindung wird getestet")


@router.post("/settings/proxmox/{cluster_id}/delete")
def proxmox_delete(cluster_id: int, user: str = Depends(web_role("admin")), db: Database = Depends(get_db)):
    c = proxmox.get_cluster(db, cluster_id)
    if not c:
        raise HTTPException(status_code=404)
    proxmox.delete_cluster(db, cluster_id)
    db.audit(user, "proxmox.delete", c["name"])
    return redirect("/settings/proxmox", msg=f"Umgebung „{c['name']}“ entfernt (VMs in Proxmox bleiben unverändert)")


# --------------------------------------------------------------------------
# VMs: Übersicht und Lebenszyklus
# --------------------------------------------------------------------------

def _require_vm(db: Database, user: str, cluster_id: int, vmid: int) -> None:
    """Benutzer mit Gruppen: nur VMs, die zu einem ihrer Hosts gehören."""
    from .permissions import allowed_ids
    ids = allowed_ids(db, user)
    if ids is None:
        return
    vm = vms.get_vm(db, cluster_id, vmid)
    if not vm or vm.get("host_id") not in ids:
        raise HTTPException(status_code=403, detail="Diese VM gehört zu keinem Host deiner Gruppen")


def _startable(db: Database, user: str, rows: list[dict]) -> list[dict]:
    """VMs, für die dieser Benutzer den automatischen Start einstellen darf (mit Gruppen: nur die eigenen Hosts)."""
    from .permissions import allowed_ids
    ids = allowed_ids(db, user)
    return [v for v in rows if not v["template"] and (ids is None or v["host_id"] in ids)]


def _back(back: str, cluster_id: int, vmid: int) -> str:
    return local_path(back, f"/vms/{cluster_id}/{vmid}")


@router.get("/vms", response_class=HTMLResponse)
def vms_page(request: Request, q: str = "", stage: str = "", user: str = Depends(require_web_user),
             db: Database = Depends(get_db)):
    rows = vms.list_vms(db)
    startable = _startable(db, user, rows)
    capacity = vms.capacity(db, rows)                       # immer über alle VMs, unabhängig von Suche und Filter
    stages = sorted({r["stage"] for r in rows if not r["template"]}, key=list(proxmox.STAGES).index)
    if stage in proxmox.STAGES:
        rows = [r for r in rows if r["stage"] == stage]
    if q:
        ql = q.lower()
        rows = [r for r in rows if ql in (r["name"] or "").lower() or ql in (r["hostname"] or "").lower()
                or ql == str(r["vmid"]) or ql in (r["node"] or "").lower()]
    errors = {c["name"]: db.get_setting(f"pve_sync_error_{c['id']}") for c in proxmox.list_clusters(db)}
    return render(request, "vms.html", vms=rows, capacity=capacity, startable=startable, q=q, stage=stage, stages=stages,
                  has_clusters=bool(errors), now_ts=int(time.time()),
                  errors={k: v for k, v in errors.items() if v},
                  last_sync=int(db.get_setting("pve_last_sync") or 0), ACTIONS=vms.ACTIONS)


@router.post("/vms/{cluster_id}/{vmid}/ip")
def vm_set_ip(cluster_id: int, vmid: int, ip: str = Form(""), user: str = Depends(web_role("operator")),
              db: Database = Depends(get_db)):
    """Feste IP für den Ping einer VM ohne Agent (leer = vom Guest-Agent bzw. aus Cloud-Init)."""
    try:
        ip = vms.clean_ip(ip)
    except ValueError as e:
        return redirect(f"/vms/{cluster_id}/{vmid}", err=str(e))
    if not vms.get_vm(db, cluster_id, vmid):
        raise HTTPException(status_code=404)
    _require_vm(db, user, cluster_id, vmid)
    vms.set_ip_manual(db, cluster_id, vmid, ip)
    db.audit(user, "vm.ip", f"{cluster_id}/{vmid} {ip or 'automatisch'}")
    return redirect(f"/vms/{cluster_id}/{vmid}", msg="Gespeichert")


@router.post("/vms/auto-start")
async def vms_auto_start(request: Request, user: str = Depends(web_role("operator")), db: Database = Depends(get_db)):
    """Auswahl, welche VMs nach einem unerwarteten Ausfall automatisch wieder starten."""
    chosen = set((await request.form()).getlist("vm"))
    for v in _startable(db, user, vms.list_vms(db)):
        on = f"{v['cluster_id']}/{v['vmid']}" in chosen
        if on != bool(v["auto_start"]):
            vms.set_auto_start(db, v["cluster_id"], v["vmid"], on)
            db.audit(user, "vm.auto_start", f"{v['cluster']}/{v['vmid']} {v['name']}: {'an' if on else 'aus'}")
    return redirect("/vms", msg="Gespeichert")


@router.post("/vms/{cluster_id}/{vmid}/auto-start")
def vm_auto_start(cluster_id: int, vmid: int, on: str = Form(""), user: str = Depends(web_role("operator")),
                  db: Database = Depends(get_db)):
    vm = vms.get_vm(db, cluster_id, vmid)
    if not vm or vm["template"]:
        raise HTTPException(status_code=404)
    _require_vm(db, user, cluster_id, vmid)
    vms.set_auto_start(db, cluster_id, vmid, on == "1")
    db.audit(user, "vm.auto_start", f"{vm['cluster']}/{vmid} {vm['name']}: {'an' if on == '1' else 'aus'}")
    return redirect(f"/vms/{cluster_id}/{vmid}", msg="Gespeichert")


@router.post("/vms/{cluster_id}/{vmid}/team")
def vm_team(cluster_id: int, vmid: int, team: str = Form(""), user: str = Depends(web_role("operator")),
            db: Database = Depends(get_db)):
    """Team einer VM ohne Agent (leer = keins)."""
    vm = vms.get_vm(db, cluster_id, vmid)
    if not vm or vm["template"] or vm["host_id"]:
        raise HTTPException(status_code=404)
    _require_vm(db, user, cluster_id, vmid)
    t = teams.get_team(db, team) if team else None
    if team and not t:
        return redirect(f"/vms/{cluster_id}/{vmid}", err="Team gibt es nicht")
    teams.set_vm_team(db, cluster_id, vmid, t)
    db.audit(user, "vm.team", f"{vm['cluster']}/{vmid} {vm['name']}: {t['name'] if t else '–'}")
    return redirect(f"/vms/{cluster_id}/{vmid}", msg="Gespeichert")


@router.post("/servers/agentless")
async def servers_agentless(request: Request, user: str = Depends(web_role("operator")), db: Database = Depends(get_db)):
    """Auswahl, welche VMs ohne Agent in der Serverliste stehen."""
    chosen = set((await request.form()).getlist("vm"))
    added = removed = 0
    for v in vms.without_agent(vms.list_vms(db)):
        on = f"{v['cluster_id']}/{v['vmid']}" in chosen
        if on != bool(v["adopted"]):
            _require_vm(db, user, v["cluster_id"], v["vmid"])
            vms.set_adopted(db, v["cluster_id"], v["vmid"], on)
            db.audit(user, "vm.adopt" if on else "vm.release", f"{v['cluster']}/{v['vmid']} {v['name']}")
            added, removed = added + on, removed + (not on)
    return redirect("/servers", msg=f"Gespeichert: {added} übernommen, {removed} herausgenommen")


@router.post("/vms/{cluster_id}/{vmid}/adopt")
def vm_adopt(cluster_id: int, vmid: int, on: str = Form(""), user: str = Depends(web_role("operator")),
             db: Database = Depends(get_db)):
    vm = vms.get_vm(db, cluster_id, vmid)
    if not vm or vm["template"]:
        raise HTTPException(status_code=404)
    _require_vm(db, user, cluster_id, vmid)
    vms.set_adopted(db, cluster_id, vmid, on == "1")
    db.audit(user, "vm.adopt" if on == "1" else "vm.release", f"{vm['cluster']}/{vmid} {vm['name']}")
    return redirect(f"/vms/{cluster_id}/{vmid}", msg="Gespeichert")


@router.get("/vms/{cluster_id}/{vmid}", response_class=HTMLResponse)
def vm_page(request: Request, cluster_id: int, vmid: int, user: str = Depends(require_web_user),
            db: Database = Depends(get_db)):
    vm = vms.get_vm(db, cluster_id, vmid)
    if not vm:
        raise HTTPException(status_code=404)
    host = db.get_host(vm["host_id"]) if vm.get("host_id") else None
    plan = db.get_plan(vm["plan_id"]) if vm.get("plan_id") else None
    import json
    try:
        guest = json.loads(vm.get("guest_json") or "null")
    except ValueError:
        guest = None
    cluster = proxmox.get_cluster(db, cluster_id) or {}
    nodes, node_error = [], ""
    if can_operate(db, user) and not vm["template"]:
        try:
            nodes = [n for n in proxmox.ProxmoxClient(cluster, timeout=5).nodes() if n != vm["node"]]
        except proxmox.ProxmoxError as e:
            node_error = str(e)
    others = [{"id": c["id"], "name": c["name"], "stage": proxmox.stage_of(c)}
              for c in proxmox.list_clusters(db) if c["id"] != cluster_id and proxmox.configured(c)]
    from . import snapaudit
    snap_flags = {f["name"]: f for f in snapaudit.check(db, vm)} if not vm["template"] else {}
    return render(request, "vm.html", vm=vm, host=host, teams_=db.query("SELECT id, name FROM teams ORDER BY LOWER(name)"),
                  vm_team=teams.team_for_vm(db, f"{cluster_id}/{vmid}"), plan_row=plan, ACTIONS=vms.ACTIONS, guest=guest,
                  snap_flags=snap_flags,
                  safety=safety.config(db), SNAP_PREFIX=safety.SNAP_PREFIX,
                  snap_rules=snapaudit.rules(db, vm), move_nodes=nodes,
                  node_stages={n: proxmox.stage_of(cluster, n) for n in nodes}, node_error=node_error,
                  move_clusters=others, moves=vmmove.moves(db, cluster_id, vmid, limit=10),
                  move_running=vmmove.running(db, cluster_id, vmid),
                  restores=restore.history(db, cluster_id, vmid), RESTORE_MODES=restore.MODES,
                  trends_limits=_trend_limits(db), **_backup_ctx(db, vm))


def _backup_ctx(db: Database, vm: dict) -> dict:
    """Abschnitt „Sichern“ der VM-Seite: Ziele, Pläne mit dieser VM, letzte einmalige Sicherung."""
    from . import backuptargets, vmpolicy
    targets = backuptargets.targets(db)
    names = {t["id"]: t for t in targets}
    plans = []
    for p in vmpolicy.policies(db):
        if p["kind"] == "backup" and any(v["cluster_id"] == vm["cluster_id"] and v["vmid"] == vm["vmid"]
                                         for v in vmpolicy.vms_for(db, p["target"])):
            plans.append(dict(p, t1=names.get(p["target1_id"]), t2=names.get(p["target2_id"])))
    return {"backup_targets": targets, "backup_plans": plans, "TTYPES": backuptargets.TYPES,
            "backup_once": vmpolicy.last_once(db, vm["cluster_id"], vm["vmid"])}


@router.post("/vms/{cluster_id}/{vmid}/backup")
def vm_backup_now(cluster_id: int, vmid: int, target1_id: int = Form(...), target2_id: str = Form(""),
                  user: str = Depends(web_role("operator")), db: Database = Depends(get_db)):
    """Diese VM jetzt einmalig sichern – an ein beliebiges Ziel, optional zusätzlich an einen zweiten Ort."""
    from . import vmpolicy
    vm = vms.get_vm(db, cluster_id, vmid)
    if not vm or vm["template"]:
        raise HTTPException(status_code=404)
    _require_vm(db, user, cluster_id, vmid)
    try:
        vmpolicy.backup_once(db, vm, target1_id, int(target2_id) if target2_id.isdigit() else None, user)
    except ValueError as e:
        return redirect(f"/vms/{cluster_id}/{vmid}#sichern", err=str(e))
    db.audit(user, "vm.backup", f"{vm['cluster']}/{vmid} {vm['name']} → Ziel {target1_id}"
                                + (f" + {target2_id}" if target2_id else ""))
    return redirect(f"/vms/{cluster_id}/{vmid}#sichern", msg="Sicherung läuft – der Stand steht unter „Sichern“")


def _trend_limits(db: Database) -> dict:
    from . import health
    hc = health.config(db)
    return {"mem": hc.get("mem_warn"), "disk": hc.get("disk_warn"), "disk_crit": hc.get("disk_crit")}


@router.get("/vms/{cluster_id}/{vmid}/trends.json")
def vm_trends(cluster_id: int, vmid: int, range: str = "1d", user: str = Depends(require_web_user),
              db: Database = Depends(get_db)):
    """Verlauf für die Diagramme auf der VM-Seite (wie ``GET /api/v1/proxmox/vms/{c}/{v}/trends``)."""
    vm = vms.get_vm(db, cluster_id, vmid)
    if not vm:
        raise HTTPException(status_code=404)
    from . import trends
    try:
        return trends.series(db, trends.vm_series_subject(vm), range)
    except ValueError as e:
        raise HTTPException(status_code=422, detail=str(e))


def can_operate(db: Database, user: str) -> bool:
    from .db import has_role
    return has_role((db.get_user(user) or {}).get("role"), "operator")


@router.post("/vms/{cluster_id}/{vmid}/migrate")
def vm_migrate(cluster_id: int, vmid: int, node: str = Form(""), user: str = Depends(web_role("operator")),
               db: Database = Depends(get_db)):
    """Auf einen anderen Node derselben Umgebung verschieben."""
    vm = vms.get_vm(db, cluster_id, vmid)
    if not vm:
        raise HTTPException(status_code=404)
    _require_vm(db, user, cluster_id, vmid)
    back = f"/vms/{cluster_id}/{vmid}#move"
    try:
        vmmove.start_node_move(db, vm, node, user)
    except (ValueError, proxmox.ProxmoxError) as e:
        return redirect(back, err=str(e))
    db.audit(user, "vm.migrate", f"{vm['cluster']}/{vmid} {vm['name']} → {node}")
    return redirect(back, msg=f"VM wird auf {node} verschoben – Stand unten unter „Verschieben“")


@router.post("/vms/{cluster_id}/{vmid}/move")
def vm_move(cluster_id: int, vmid: int, cluster: int = Form(0), node: str = Form(""), storage: str = Form(""),
            bridge: str = Form(""), delete_source: str = Form(""), confirm_name: str = Form(""),
            user: str = Depends(web_role("admin")), db: Database = Depends(get_db)):
    """In eine andere Proxmox-Umgebung verschieben (z. B. Test → Produktion)."""
    vm = vms.get_vm(db, cluster_id, vmid)
    if not vm:
        raise HTTPException(status_code=404)
    back = f"/vms/{cluster_id}/{vmid}#move"
    if confirm_name.strip() != (vm["name"] or str(vmid)):
        return redirect(back, err="Zum Verschieben den Namen der VM exakt eingeben")
    try:
        move_id = vmmove.start_cluster_move(db, vm, cluster, node, storage, bridge, bool(delete_source), user)
    except (ValueError, proxmox.ProxmoxError) as e:
        return redirect(back, err=str(e))
    m = vmmove.get_move(db, move_id)
    db.audit(user, "vm.move", f"{vm['cluster']}/{vmid} {vm['name']} → {m['dst_cluster']}/{m['dst_vmid']}"
             f"{' (Quelle wird gelöscht)' if delete_source else ''}")
    return redirect(back, msg=f"Umzug nach {m['dst_cluster']} läuft (VM {m['dst_vmid']} auf {m['dst_node']}) – "
                              "das kann je nach Plattengröße dauern")


@router.post("/vms/{cluster_id}/{vmid}/guest")
def vm_guest_refresh(cluster_id: int, vmid: int, user: str = Depends(web_role("operator")),
                     db: Database = Depends(get_db)):
    """Guest-Agent-Infos jetzt lesen – nur lesend, daher auch für fremde VMs."""
    vm = vms.get_vm(db, cluster_id, vmid)
    if not vm:
        raise HTTPException(status_code=404)
    try:
        info = vms.refresh_guest(db, vm)
    except proxmox.ProxmoxError as e:
        return redirect(f"/vms/{cluster_id}/{vmid}", err=f"Guest-Agent: {e}")
    if info.get("error"):
        return redirect(f"/vms/{cluster_id}/{vmid}", err=f"Guest-Agent antwortet nicht: {info['error']}")
    return redirect(f"/vms/{cluster_id}/{vmid}", msg="Gastsystem gelesen")


@router.post("/vms/sync")
def vms_sync(back: str = Form(""), user: str = Depends(web_role("operator")), db: Database = Depends(get_db)):
    result = vms.sync_all(db, details=True)
    db.audit(user, "vms.sync", str(result)[:200])
    if back.startswith("/vms/") and not back.startswith("//"):      # z. B. nach dem Zurückholen: VM-Seite öffnen
        return redirect(back, msg="Backups neu eingelesen")
    if not result:
        return redirect("/vms", msg="Keine Proxmox-Umgebung eingerichtet")
    parts = []
    for c in proxmox.list_clusters(db):
        if c["name"] not in result:
            continue
        if isinstance(result[c["name"]], str):                    # Fehlermeldung
            parts.append(f"{c['name']}: {result[c['name']]}")
            continue
        vms_n, tpl_n = vms.cluster_counts(db, c["id"])
        parts.append(f"{c['name']}: {pl_count(vms_n, 'VM|VMs')}" + (f" und {pl_count(tpl_n, 'Template|Templates')}" if tpl_n else ""))
    return redirect("/vms", msg="Abgleich fertig – " + ", ".join(parts))


@router.post("/vms/{cluster_id}/{vmid}/action")
def vm_action(cluster_id: int, vmid: int, what: str = Form(...), back: str = Form(""),
              user: str = Depends(web_role("operator")), db: Database = Depends(get_db)):
    if what not in vms.ACTIONS:
        raise HTTPException(status_code=404)
    _require_vm(db, user, cluster_id, vmid)
    try:
        vms.action(db, cluster_id, vmid, what, by=user)
    except proxmox.ProxmoxError as e:
        return redirect(_back(back, cluster_id, vmid), err=str(e))
    vms.refresh_soon(db)
    db.audit(user, f"vm.{what}", f"{cluster_id}/{vmid}")
    return redirect(_back(back, cluster_id, vmid), msg=f"VM {vmid}: {vms.ACTIONS[what]} ausgelöst")


@router.post("/vms/{cluster_id}/{vmid}/snapshot")
def vm_snapshot(cluster_id: int, vmid: int, action: str = Form(...), name: str = Form(""),
                description: str = Form(""), vmstate: str = Form(""), start: str = Form(""),
                confirm_name: str = Form(""), user: str = Depends(web_role("operator")),
                db: Database = Depends(get_db)):
    """Snapshot erstellen (Operator), löschen und zurücksetzen (Admin, Name der VM bestätigen)."""
    vm = vms.get_vm(db, cluster_id, vmid)
    if not vm or vm["template"] or action not in ("create", "delete", "rollback"):
        raise HTTPException(status_code=404)
    _require_vm(db, user, cluster_id, vmid)
    back = f"/vms/{cluster_id}/{vmid}#snapshots"
    from .db import has_role
    if action != "create" and not has_role((db.get_user(user) or {}).get("role"), "admin"):
        raise HTTPException(status_code=403, detail="Löschen und Zurücksetzen nur für Admins")
    if action == "rollback" and confirm_name.strip() != (vm["name"] or str(vmid)):
        return redirect(back, err="Zum Zurücksetzen den Namen der VM exakt eingeben")
    try:
        if action == "create":
            vms.snapshot(db, vm, name.strip(), description.strip()[:200] or f"von {user} über syschecker",
                         bool(vmstate), by=user)
            msg = f"Snapshot {name.strip()} erstellt"
        elif action == "delete":
            vms.snapshot_delete(db, vm, name, by=user)
            msg = f"Snapshot {name} gelöscht"
        else:
            vms.rollback(db, vm, name, bool(start), by=user)
            msg = f"VM auf Snapshot {name} zurückgesetzt" + (" und gestartet" if start else "")
    except proxmox.ProxmoxError as e:
        return redirect(back, err=str(e))
    db.audit(user, f"vm.snapshot.{action}", f"{vm['cluster']}/{vmid} {vm['name']}: {name}")
    return redirect(back, msg=msg)


@router.post("/vms/{cluster_id}/{vmid}/delete")
def vm_delete(cluster_id: int, vmid: int, confirm_name: str = Form(""), delete_host: str = Form(""),
              user: str = Depends(web_role("admin")), db: Database = Depends(get_db)):
    vm = vms.get_vm(db, cluster_id, vmid)
    if not vm:
        raise HTTPException(status_code=404)
    if confirm_name.strip() != (vm["name"] or str(vmid)):
        return redirect(f"/vms/{cluster_id}/{vmid}", err="Zum Löschen den Namen der VM exakt eingeben")
    try:
        vms.delete(db, cluster_id, vmid, by=user)
    except proxmox.ProxmoxError as e:
        return redirect(f"/vms/{cluster_id}/{vmid}", err=f"Löschen fehlgeschlagen: {e}")
    if delete_host and vm.get("host_id"):
        db.delete_host(vm["host_id"])
    db.audit(user, "vm.delete", f"{vm['cluster']}/{vmid} {vm['name']}")
    return redirect("/vms", msg=f"VM {vmid} ({vm['name']}) gelöscht")


@router.post("/vms/{cluster_id}/{vmid}/rebuild")
def vm_rebuild(cluster_id: int, vmid: int, confirm_name: str = Form(""), backup: str = Form(""),
               user: str = Depends(web_role("admin")), db: Database = Depends(get_db)):
    vm = vms.get_vm(db, cluster_id, vmid)
    if not vm or not vm.get("plan_id"):
        return redirect(f"/vms/{cluster_id}/{vmid}", err="Neu aufsetzen geht nur für VMs mit Bauplan")
    if confirm_name.strip() != (vm["name"] or str(vmid)):
        return redirect(f"/vms/{cluster_id}/{vmid}", err="Zum Neu-Aufsetzen den Namen der VM exakt eingeben")
    if not vms.rebuild(db, vm, vm["plan_id"], vm.get("host_id"), user, backup=bool(backup)):
        return redirect(f"/vms/{cluster_id}/{vmid}", err="Für diesen Bauplan läuft bereits ein Erstellen/Neu-Aufsetzen")
    db.audit(user, "vm.rebuild", f"{vm['cluster']}/{vmid} {vm['name']}{'' if backup else ' (ohne Backup)'}")
    return redirect(f"/plans/{vm['plan_id']}", msg=("VM wird gesichert, gelöscht und nach dem Bauplan neu erstellt …"
                                                   if backup else "VM wird gelöscht und nach dem Bauplan neu erstellt …"))


# --------------------------------------------------------------------------
# VM-Vorlagen (Katalog für Bestellungen)
# --------------------------------------------------------------------------

@router.get("/vm-templates", response_class=HTMLResponse)
def vm_templates(request: Request, edit: str = "", user: str = Depends(web_role("operator")),
                 db: Database = Depends(get_db)):
    tpl = catalog.get_template(db, edit) if edit and edit != "new" else None
    cid = (tpl or {}).get("cluster") or (proxmox.get_cluster(db) or {}).get("id")
    from .pvemon import template_problems
    broken = {c["id"]: template_problems(db, c["id"]) for c in proxmox.list_clusters(db)}
    return render(request, "vm_templates.html", templates_=catalog.list_templates(db), tpl=tpl, editing=bool(edit),
                  broken=broken,
                  clusters=proxmox.list_clusters(db), profiles=db.list_profiles(), MANAGED_MODES=catalog.MANAGED_MODES,
                  px=proxmox.choices(db, cid) if edit else None, defaults=catalog.DEFAULTS)


@router.post("/vm-templates")
async def vm_template_save(request: Request, user: str = Depends(web_role("admin")), db: Database = Depends(get_db)):
    form = await request.form()
    tid = int(form.get("id") or 0) or None
    try:
        data = catalog.save_form(db, dict(form), form.getlist("packages"), tid)
    except ValueError as e:
        return redirect(f"/vm-templates?edit={tid or 'new'}", err=str(e))
    db.audit(user, "vm_template.save", data["name"])
    return redirect("/vm-templates", msg=f"Vorlage „{data['title']}“ gespeichert")


@router.post("/vm-templates/{tid}/delete")
def vm_template_delete(tid: int, user: str = Depends(web_role("admin")), db: Database = Depends(get_db)):
    catalog.delete(db, tid)
    db.audit(user, "vm_template.delete", str(tid))
    return redirect("/vm-templates", msg="Vorlage gelöscht")


@router.post("/vms/{cluster_id}/{vmid}/restore")
async def vm_restore(cluster_id: int, vmid: int, request: Request, user: str = Depends(web_role("operator")),
                     db: Database = Depends(get_db)):
    """Aus einem Backup wiederherstellen: als neue VM (Operator) oder die bestehende ersetzen (Admin)."""
    from .db import has_role
    vm = vms.get_vm(db, cluster_id, vmid)
    if not vm:
        raise HTTPException(status_code=404)
    _require_vm(db, user, cluster_id, vmid)
    form = dict(await request.form())
    for k in ("start", "network", "backup_first"):
        form.setdefault(k, "")
    try:
        opts = restore.validate(vm, form)
        if opts["mode"] == "replace" and not has_role((db.get_user(user) or {}).get("role") or "viewer", "admin"):
            raise ValueError("Eine VM ersetzen dürfen nur Admins – „Als neue VM“ geht auch für Operatoren")
        rid = restore.start(db, vm, opts, user)
    except ValueError as e:
        return redirect(f"/vms/{cluster_id}/{vmid}#dlg-restore", err=str(e))
    db.audit(user, f"vm.restore_{opts['mode']}", f"{cluster_id}/{vmid} {opts['volid']}")
    return redirect(f"/vms/{cluster_id}/{vmid}#wiederherstellen",
                    msg=f"Wiederherstellung #{rid} gestartet – Fortschritt unter „Wiederherstellen“")
