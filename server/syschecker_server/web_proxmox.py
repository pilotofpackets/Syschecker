"""Web-Oberfläche: Proxmox-Umgebungen (mehrere Cluster/Standorte)."""

from __future__ import annotations

import re

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse

from . import proxmox
from .db import Database
from .deps import get_db, web_role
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
        info = proxmox.choices(db, cfg["id"])
        if not info["error"]:
            try:
                version = proxmox.ProxmoxClient(cfg, timeout=10).version().get("version", "")
            except proxmox.ProxmoxError as e:
                info["error"] = str(e)
    snippet = proxmox.firstboot_snippet(base_url(request), ca_pem(request))
    return render(request, "proxmox.html", cfg=cfg, clusters=clusters, info=info, pve_version=version,
                  snippet=snippet)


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
    for key in ("url", "token_id", "tls_mode", "node", "storage", "bridge", "snippet_storage", "snippet_name"):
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
