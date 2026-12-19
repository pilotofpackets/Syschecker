"""Web und API: Proxmox-Zustand (Proxmox → Zustand) samt Proxmox Backup Server."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Body, Depends, HTTPException, Query, Request
from fastapi.responses import HTMLResponse

from . import pbs, proxmox, pvemon
from .db import Database
from .deps import api_role, get_db, require_web_user, web_role
from .web import redirect, render
from .plural import count as pl_count

router = APIRouter(include_in_schema=False)
api = APIRouter(prefix="/api/v1", tags=["proxmox"])


@router.get("/proxmox-health", response_class=HTMLResponse)
def health_page(request: Request, pbs_edit: str = Query("", alias="pbs"), user: str = Depends(require_web_user),
                db: Database = Depends(get_db)):
    edit = pbs.get_server(db, pbs_edit) if pbs_edit.isdigit() else ({} if pbs_edit == "new" else None)
    from . import snapaudit
    return render(request, "proxmox_health.html", clusters=pvemon.overview(db), cfg=pvemon.config(db),
                  snap_cleanup=snapaudit.fleet(db),
                  pbs_servers=pbs.overview(db), pbs_edit=pbs.masked(edit) if edit else edit,
                  pbs_suggest=pbs.suggestions(db) if pbs_edit == "new" else [])


def _save_pbs(db: Database, form: dict, sid: int | None, fetch: bool) -> tuple[dict, str]:
    """Prüfen und speichern; ohne Fingerprint wird er vom Server übernommen. -> (Server, Hinweis)"""
    old = pbs.get_server(db, sid) if sid else None
    if sid and not old:
        raise HTTPException(status_code=404)
    cfg = pbs.clean(form, old)
    note = ""
    if not cfg["fingerprint"] or fetch:
        try:
            cfg["fingerprint"] = pbs.fetch_fingerprint(cfg)
        except (proxmox.ProxmoxError, OSError) as e:
            raise ValueError(f"Backup Server nicht erreichbar: {e}")
        note = f" – Fingerprint übernommen ({cfg['fingerprint'][:23]}…), bitte mit dem Dashboard des PBS vergleichen"
    other = db.one("SELECT id FROM pbs_servers WHERE name = ?", (cfg["name"],))
    if other and other["id"] != sid:
        raise ValueError(f"Einen Backup Server „{cfg['name']}“ gibt es schon")
    sid = pbs.save(db, cfg, sid)
    server = pbs.get_server(db, sid)
    pbs.check_server(db, server)
    return server, note


@router.post("/pbs-servers")
async def pbs_save(request: Request, user: str = Depends(web_role("admin")), db: Database = Depends(get_db)):
    form = dict(await request.form())
    sid = int(form.get("id") or 0) or None
    try:
        server, note = _save_pbs(db, form, sid, bool(form.get("fetch_fingerprint")))
    except ValueError as e:
        return redirect(f"/proxmox-health?pbs={sid or 'new'}", err=str(e))
    db.audit(user, "pbs.save", f"{server['name']} {server['url']}")
    r = db.one("SELECT error FROM pbs_health WHERE server_id = ?", (server["id"],))
    if r and r["error"]:
        return redirect(f"/proxmox-health?pbs={server['id']}", err=f"Gespeichert, aber: {r['error']}")
    return redirect("/proxmox-health#pbs", msg=f"Backup Server „{server['name']}“ gespeichert{note}")


@router.post("/pbs-servers/{sid}/delete")
def pbs_delete(sid: int, user: str = Depends(web_role("admin")), db: Database = Depends(get_db)):
    s = pbs.get_server(db, sid)
    if not s:
        raise HTTPException(status_code=404)
    pbs.delete(db, sid)
    db.audit(user, "pbs.delete", s["name"])
    return redirect("/proxmox-health", msg=f"Backup Server „{s['name']}“ entfernt")


@router.post("/proxmox-health/check")
def health_check(user: str = Depends(web_role("operator")), db: Database = Depends(get_db)):
    result = pvemon.check_all(db)
    db.audit(user, "proxmox.health_check", ", ".join(result) or "–")
    if not result:
        return redirect("/proxmox-health", err="Keine Proxmox-Umgebung und kein Backup Server eingerichtet")
    problems = sum(1 for r in result.values() for i in r["issues"] if i["severity"] != "info")
    return redirect("/proxmox-health", msg=f"Geprüft – {pl_count(problems, 'Problem|Probleme')}")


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
    """Zustand aller Proxmox-Umgebungen: Nodes, Storages (mit Prognose), ZFS, Ceph, Quorum, Zertifikate, Probleme.
    Je Node ausstehende Updates nur zur Anzeige: ``updates`` (Anzahl), ``update_list`` (package, old, new, origin,
    kind = kernel | qemu | pve | other), ``update_kernel`` (danach Neustart nötig), ``update_qemu``. Je Storage
    ``same_fs`` (liegt auf derselben Platte wie dieser Storage, Belegung gilt für beide) und bei Verzeichnis-Storages
    mit Sicherungen ``backup_count``/``backup_bytes`` (was wirklich darin liegt)."""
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


# --------------------------------------------------------------------------
# Proxmox Backup Server (API)
# --------------------------------------------------------------------------

@api.get("/pbs", tags=["proxmox"])
def api_pbs(user: str = Depends(api_role("viewer")), db: Database = Depends(get_db)):
    """Backup Server mit letztem Stand: Datastores (Belegung, Prognose, Prüf-Status, Gruppen mit letzter Sicherung),
    Prüf- und Sync-Aufträge, Probleme. Das Token-Geheimnis wird nie ausgegeben."""
    return pbs.overview(db)


@api.post("/pbs", tags=["proxmox"])
def api_pbs_create(body: dict[str, Any] = Body(...), user: str = Depends(api_role("admin")),
                   db: Database = Depends(get_db)):
    """Backup Server anlegen: name, url (https://pbs:8007), token_id (benutzer@pbs!name), token_secret, optional
    fingerprint (sonst vom Server übernommen) und stale_days (Warnung, wenn eine VM so viele Tage nicht gesichert wurde).
    Prüft sofort."""
    try:
        server, _ = _save_pbs(db, body, None, False)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    db.audit(user, "pbs.save", f"{server['name']} (API)")
    return next(s for s in pbs.overview(db) if s["id"] == server["id"])


@api.put("/pbs/{sid}", tags=["proxmox"])
def api_pbs_update(sid: int, body: dict[str, Any] = Body(...), user: str = Depends(api_role("admin")),
                   db: Database = Depends(get_db)):
    """Ändern; ein leeres token_secret behält das gespeicherte, fetch_fingerprint=true übernimmt den Fingerprint neu."""
    try:
        server, _ = _save_pbs(db, body, sid, bool(body.get("fetch_fingerprint")))
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    db.audit(user, "pbs.save", f"{server['name']} (API)")
    return next(s for s in pbs.overview(db) if s["id"] == server["id"])


@api.delete("/pbs/{sid}", tags=["proxmox"])
def api_pbs_delete(sid: int, user: str = Depends(api_role("admin")), db: Database = Depends(get_db)):
    s = pbs.get_server(db, sid)
    if not s:
        raise HTTPException(status_code=404, detail="Backup Server nicht gefunden")
    pbs.delete(db, sid)
    db.audit(user, "pbs.delete", f"{s['name']} (API)")
    return {"ok": True}


@api.post("/pbs/{sid}/check", tags=["proxmox"])
def api_pbs_check(sid: int, user: str = Depends(api_role("operator")), db: Database = Depends(get_db)):
    """Jetzt prüfen (sonst alle 5 Minuten mit der Proxmox-Überwachung)."""
    s = pbs.get_server(db, sid)
    if not s:
        raise HTTPException(status_code=404, detail="Backup Server nicht gefunden")
    r = pbs.check_server(db, s)
    return {"issues": r["issues"], "error": r["error"]}
