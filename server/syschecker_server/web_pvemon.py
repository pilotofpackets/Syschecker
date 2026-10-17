"""Web und API: Proxmox-Zustand (Bereitstellen → Proxmox-Zustand)."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Body, Depends, HTTPException, Request
from fastapi.responses import HTMLResponse

from . import pvemon
from .db import Database
from .deps import api_role, get_db, require_web_user, web_role
from .web import redirect, render

router = APIRouter(include_in_schema=False)
api = APIRouter(prefix="/api/v1", tags=["proxmox"])


@router.get("/proxmox-health", response_class=HTMLResponse)
def health_page(request: Request, user: str = Depends(require_web_user), db: Database = Depends(get_db)):
    return render(request, "proxmox_health.html", clusters=pvemon.overview(db), cfg=pvemon.config(db))


@router.post("/proxmox-health/check")
def health_check(user: str = Depends(web_role("operator")), db: Database = Depends(get_db)):
    result = pvemon.check_all(db)
    db.audit(user, "proxmox.health_check", ", ".join(result) or "–")
    if not result:
        return redirect("/proxmox-health", err="Keine Proxmox-Umgebung eingerichtet")
    problems = sum(1 for r in result.values() for i in r["issues"] if i["severity"] != "info")
    return redirect("/proxmox-health", msg=f"Geprüft – {problems} Problem(e)")


@router.post("/proxmox-health/settings")
async def health_settings(request: Request, user: str = Depends(web_role("admin")), db: Database = Depends(get_db)):
    form = dict(await request.form())
    form.setdefault("enabled", "")
    try:
        pvemon.save_config(db, form)
    except ValueError as e:
        return redirect("/proxmox-health", err=str(e))
    db.audit(user, "proxmox.health_settings", "")
    return redirect("/proxmox-health", msg="Grenzwerte gespeichert")


@api.get("/proxmox/health")
def api_health(user: str = Depends(api_role("viewer")), db: Database = Depends(get_db)):
    """Zustand aller Proxmox-Umgebungen: Nodes, Storages (mit Prognose), ZFS, Ceph, Quorum, Zertifikate, Probleme."""
    return pvemon.overview(db)


@api.post("/proxmox/health/check")
def api_health_check(user: str = Depends(api_role("operator")), db: Database = Depends(get_db)):
    """Jetzt prüfen (sonst alle 5 Minuten); liefert die Probleme je Umgebung."""
    result = pvemon.check_all(db)
    db.audit(user, "proxmox.health_check", ", ".join(result) or "–")
    return {name: {"issues": r["issues"], "error": r["error"]} for name, r in result.items()}


@api.get("/proxmox/health/settings")
def api_health_settings(user: str = Depends(api_role("viewer")), db: Database = Depends(get_db)):
    return pvemon.config(db)


@api.put("/proxmox/health/settings")
def api_health_settings_put(body: dict[str, Any] = Body(...), user: str = Depends(api_role("admin")),
                            db: Database = Depends(get_db)):
    """Grenzwerte: storage_warn/storage_crit (%), forecast_days, cert_days, mem_warn (%), load_factor, enabled."""
    try:
        cfg = pvemon.save_config(db, body)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    db.audit(user, "proxmox.health_settings", "API")
    return cfg
