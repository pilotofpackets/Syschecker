"""Web-Oberfläche: Proxmox-Umgebungen (mehrere Cluster/Standorte)."""

from __future__ import annotations

import json
import re

from fastapi import APIRouter, Depends, Form, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse

from . import catalog, proxmox, safety, vms
from .db import Database
from .deps import get_db, require_web_user, web_role
from .provisioning import base_url, ca_pem
from .web import redirect, render

router = APIRouter(include_in_schema=False)


@router.get("/proxmox/choices")
def proxmox_choices(cluster: int = 0, user: str = Depends(web_role("operator")), db: Database = Depends(get_db)):
    c = proxmox.choices(db, cluster or None)
    return JSONResponse({"nodes": c["nodes"], "templates": c["templates"], "bridges": c["bridges"],
                         "storages": c["storages"], "error": c["error"], "default_node": c["cfg"].get("node"),
                         "default_bridge": c["cfg"].get("bridge"), "default_storage": c["cfg"].get("storage")})


@router.get("/settings/proxmox", response_class=HTMLResponse)
def proxmox_settings(request: Request, cluster: str = "", test: str = "", user: str = Depends(web_role("admin")),
                     db: Database = Depends(get_db)):
    clusters = proxmox.list_clusters(db)
    if cluster == "new" or not clusters:
        cfg = dict(proxmox.DEFAULT_CONFIG, id=None, name="" if clusters else "Standard")
    else:
        cfg = proxmox.get_cluster(db, int(cluster) if cluster.isdigit() else None)
        if cfg is None:
            raise HTTPException(status_code=404)
    info, version = None, ""
    if test and cfg.get("id") and proxmox.configured(cfg):
        info = proxmox.choices(db, cfg["id"], checks=True)
        if not info["error"]:
            try:
                version = proxmox.ProxmoxClient(cfg, timeout=10).version().get("version", "")
            except proxmox.ProxmoxError as e:
                info["error"] = str(e)
    snippet = proxmox.firstboot_snippet(base_url(request), ca_pem(request))
    return render(request, "proxmox.html", cfg=cfg, clusters=clusters, info=info, pve_version=version,
                  snippet=snippet, safety=safety.config(db), ON_ERROR=safety.ON_ERROR)


@router.post("/settings/proxmox/safety")
async def proxmox_safety_save(request: Request, user: str = Depends(web_role("admin")),
                              db: Database = Depends(get_db)):
    form = dict(await request.form())
    try:
        cfg = safety.save_config(db, form)
    except ValueError as e:
        return redirect("/settings/proxmox#safety", err=str(e))
    db.audit(user, "proxmox.safety", json.dumps(cfg))
    return redirect("/settings/proxmox#safety", msg="Sicherheitsnetz gespeichert")


@router.post("/settings/proxmox")
async def proxmox_save(request: Request, user: str = Depends(web_role("admin")), db: Database = Depends(get_db)):
    form = await request.form()
    cid = int(form.get("cluster_id") or 0) or None
    cfg = (proxmox.get_cluster(db, cid) if cid else None) or dict(proxmox.DEFAULT_CONFIG)
    back = f"/settings/proxmox?cluster={cid or 'new'}"
    name = str(form.get("name") or "").strip()
    if not name or not re.match(r"^[\w .\-()äöüÄÖÜß]{1,60}$", name):
        return redirect(back, err="Name der Umgebung fehlt oder enthält ungültige Zeichen (z. B. „Standort A“)")
    if any(c["name"] == name and c["id"] != cid for c in proxmox.list_clusters(db)):
        return redirect(back, err="Name ist bereits vergeben")
    cfg["name"] = name
    for key in ("url", "token_id", "tls_mode", "node", "storage", "bridge", "snippet_storage", "snippet_name",
                "backup_storage"):
        if key in form:
            cfg[key] = str(form.get(key) or "").strip()
    if form.get("token_secret"):
        cfg["token_secret"] = str(form.get("token_secret")).strip()
    if "fingerprint" in form:
        cfg["fingerprint"] = str(form.get("fingerprint") or "").strip().upper()
    if "ca_pem" in form:
        cfg["ca_pem"] = str(form.get("ca_pem") or "").strip()
    if cfg["url"] and not cfg["url"].startswith("https://"):
        return redirect(back, err="URL muss mit https:// beginnen, z. B. https://pve.lan:8006")
    if cfg["token_id"] and not re.match(r"^[^@\s]+@[^!\s]+![A-Za-z0-9_.-]+$", cfg["token_id"]):
        return redirect(back, err="Token-ID im Format benutzer@realm!tokenname (z. B. root@pam!syschecker)")
    if cfg["tls_mode"] not in ("fingerprint", "ca", "none"):
        cfg["tls_mode"] = "fingerprint"
    if form.get("fetch_fingerprint") == "1" and cfg["url"]:
        try:
            cfg["fingerprint"] = proxmox.ProxmoxClient(cfg, timeout=10).peer_fingerprint()
        except (proxmox.ProxmoxError, OSError) as e:
            return redirect(back, err=f"Fingerprint nicht abrufbar: {e}")
    cid = proxmox.save_cluster(db, cfg, cid)
    db.audit(user, "proxmox.config", f"{name}: {cfg['url']}")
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


def _back(back: str, cluster_id: int, vmid: int) -> str:
    return back if back.startswith("/") and not back.startswith("//") else f"/vms/{cluster_id}/{vmid}"


@router.get("/vms", response_class=HTMLResponse)
def vms_page(request: Request, q: str = "", user: str = Depends(require_web_user), db: Database = Depends(get_db)):
    rows = vms.list_vms(db)
    if q:
        ql = q.lower()
        rows = [r for r in rows if ql in (r["name"] or "").lower() or ql in (r["hostname"] or "").lower()
                or ql == str(r["vmid"]) or ql in (r["node"] or "").lower()]
    errors = {c["name"]: db.get_setting(f"pve_sync_error_{c['id']}") for c in proxmox.list_clusters(db)}
    return render(request, "vms.html", vms=rows, q=q, errors={k: v for k, v in errors.items() if v},
                  last_sync=int(db.get_setting("pve_last_sync") or 0), ACTIONS=vms.ACTIONS)


@router.post("/vms/{cluster_id}/{vmid}/ip")
def vm_set_ip(cluster_id: int, vmid: int, ip: str = Form(""), user: str = Depends(web_role("operator")),
              db: Database = Depends(get_db)):
    """Feste IP für den Ping einer VM ohne Agent (leer = vom Guest-Agent bzw. aus Cloud-Init)."""
    import ipaddress
    ip = ip.strip()
    if ip:
        try:
            ip = str(ipaddress.IPv4Address(ip))
        except ValueError:
            return redirect(f"/vms/{cluster_id}/{vmid}", err="Ungültige IPv4-Adresse")
    if not vms.get_vm(db, cluster_id, vmid):
        raise HTTPException(status_code=404)
    db.execute("UPDATE proxmox_vms SET ip_manual = ?, ping_alert = 0, ping_ok_at = NULL WHERE cluster_id = ? "
               "AND vmid = ?", (ip, cluster_id, vmid))
    db.audit(user, "vm.ip", f"{cluster_id}/{vmid} {ip or 'automatisch'}")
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
    return render(request, "vm.html", vm=vm, host=host, plan_row=plan, ACTIONS=vms.ACTIONS, guest=guest,
                  safety=safety.config(db), SNAP_PREFIX=safety.SNAP_PREFIX)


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
def vms_sync(user: str = Depends(web_role("operator")), db: Database = Depends(get_db)):
    result = vms.sync_all(db, details=True)
    db.audit(user, "vms.sync", str(result)[:200])
    if not result:
        return redirect("/vms", msg="Keine Proxmox-Umgebung eingerichtet")
    parts = []
    for c in proxmox.list_clusters(db):
        if c["name"] not in result:
            continue
        if isinstance(result[c["name"]], str):                    # Fehlermeldung
            parts.append(f"{c['name']}: {result[c['name']]}")
            continue
        n = db.one("SELECT SUM(template = 0) AS vms, SUM(template = 1) AS tpl FROM proxmox_vms WHERE cluster_id = ?",
                   (c["id"],))
        vms_n, tpl_n = n["vms"] or 0, n["tpl"] or 0
        parts.append(f"{c['name']}: {vms_n} VM(s)" + (f" und {tpl_n} Template(s)" if tpl_n else ""))
    return redirect("/vms", msg="Abgleich fertig – " + ", ".join(parts))


@router.post("/vms/{cluster_id}/{vmid}/action")
def vm_action(cluster_id: int, vmid: int, what: str = Form(...), back: str = Form(""),
              user: str = Depends(web_role("operator")), db: Database = Depends(get_db)):
    if what not in vms.ACTIONS:
        raise HTTPException(status_code=404)
    _require_vm(db, user, cluster_id, vmid)
    try:
        vms.action(db, cluster_id, vmid, what)
    except proxmox.ProxmoxError as e:
        return redirect(_back(back, cluster_id, vmid), err=str(e))
    vms.refresh_soon()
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
                         bool(vmstate))
            msg = f"Snapshot {name.strip()} erstellt"
        elif action == "delete":
            vms.snapshot_delete(db, vm, name)
            msg = f"Snapshot {name} gelöscht"
        else:
            vms.rollback(db, vm, name, bool(start))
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
        vms.delete(db, cluster_id, vmid)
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
    return render(request, "vm_templates.html", templates_=catalog.list_templates(db), tpl=tpl, editing=bool(edit),
                  clusters=proxmox.list_clusters(db), profiles=db.list_profiles(), MANAGED_MODES=catalog.MANAGED_MODES,
                  px=proxmox.choices(db, cid) if edit else None, defaults=catalog.DEFAULTS)


@router.post("/vm-templates")
async def vm_template_save(request: Request, user: str = Depends(web_role("admin")), db: Database = Depends(get_db)):
    form = await request.form()
    tid = int(form.get("id") or 0) or None
    try:
        data = catalog.clean(db, dict(form))
        from . import pkgcatalog
        data["config"]["packages"] = list(dict.fromkeys(p for p in form.getlist("packages") if p))
        pkgcatalog.check(db, data["config"]["packages"], "VM-Vorlage")
    except ValueError as e:
        return redirect(f"/vm-templates?edit={tid or 'new'}", err=str(e))
    other = catalog.get_template(db, data["name"])
    if other and other["id"] != tid:
        return redirect(f"/vm-templates?edit={tid or 'new'}", err="Kennung bereits vergeben")
    catalog.save(db, data, tid)
    db.audit(user, "vm_template.save", data["name"])
    return redirect("/vm-templates", msg=f"Vorlage „{data['title']}“ gespeichert")


@router.post("/vm-templates/{tid}/delete")
def vm_template_delete(tid: int, user: str = Depends(web_role("admin")), db: Database = Depends(get_db)):
    db.execute("DELETE FROM vm_templates WHERE id = ?", (tid,))
    db.audit(user, "vm_template.delete", str(tid))
    return redirect("/vm-templates", msg="Vorlage gelöscht")
