"""Web-Oberfläche: Verwaltung (Backups, Freigabe neuer Hosts)."""

from __future__ import annotations

import os

from fastapi import APIRouter, Depends, Form, HTTPException, Request
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import FileResponse, HTMLResponse

from . import adminops, backup, offsite
from .db import Database
from .deps import get_db, get_settings, web_role
from .web import redirect, render

router = APIRouter(include_in_schema=False)


@router.get("/settings/backup", response_class=HTMLResponse)
def backup_page(request: Request, user: str = Depends(web_role("admin")), db: Database = Depends(get_db),
                settings=Depends(get_settings)):
    return render(request, "backup.html", cfg=backup.config(db), backups=backup.list_backups(settings),
                  off=offsite.masked(offsite.config(db)), OFF_TYPES=offsite.TYPES,
                  off_last=int(db.get_setting("offsite_last") or 0), off_result=db.get_setting("offsite_last_result") or "",
                  last=int(db.get_setting("backup_last") or 0), last_result=db.get_setting("backup_last_result") or "",
                  directory=str(backup.backup_dir(settings)), ENCRYPT_MODES=backup.ENCRYPT_MODES,
                  phrase_env=bool(os.environ.get("SYSCHECKER_BACKUP_PASSPHRASE")),
                  phrase_set=bool(db.get_setting("backup_passphrase")))


@router.post("/settings/backup")
def backup_settings(enabled: str = Form(""), time: str = Form("02:30"), keep_days: int = Form(14),
                    encrypt: str = Form("off"), passphrase: str = Form(""), passphrase2: str = Form(""),
                    user: str = Depends(web_role("admin")), db: Database = Depends(get_db)):
    try:
        adminops.save_backup_settings(db, user, bool(enabled), time, keep_days, encrypt, passphrase, passphrase2)
    except ValueError as e:
        return redirect("/settings/backup", err=str(e))
    return redirect("/settings/backup", msg="Gespeichert")


@router.post("/settings/backup/now")
def backup_now(user: str = Depends(web_role("admin")), db: Database = Depends(get_db), settings=Depends(get_settings)):
    try:
        info = adminops.run_backup(db, settings, user)
    except adminops.BACKUP_ERRORS as e:
        return redirect("/settings/backup", err=f"Backup fehlgeschlagen: {e}")
    if info.get("offsite", "").startswith("Fehler"):
        return redirect("/settings/backup", err=f"Backup {info['name']} erstellt, aber Kopie fehlgeschlagen: "
                                                f"{info['offsite'][7:]}")
    return redirect("/settings/backup", msg=f"Backup erstellt: {info['name']}"
                    + (" – Kopie am zweiten Ort ok" if info.get("offsite") else ""))


@router.post("/settings/backup/offsite")
async def offsite_save(request: Request, user: str = Depends(web_role("admin")), db: Database = Depends(get_db),
                       settings=Depends(get_settings)):
    form = dict(await request.form())
    try:
        cfg = offsite.save_config(db, form)
    except ValueError as e:
        return redirect("/settings/backup#offsite", err=str(e))
    db.audit(user, "backup.offsite", f"{cfg['type']} {'an' if cfg['enabled'] else 'aus'}")
    action = form.get("action") or ""
    if action in ("keyscan", "test", "copy_latest"):
        try:
            ok, text = await run_in_threadpool(adminops.offsite_action, db, settings, action)
        except (offsite.OffsiteError, OSError) as e:
            return redirect("/settings/backup#offsite", err=f"{e}")
        return redirect("/settings/backup#offsite", **({"msg": text} if ok else {"err": text}))
    return redirect("/settings/backup#offsite", msg="Gespeichert")


@router.get("/settings/backup/file/{name}")
def backup_download(name: str, user: str = Depends(web_role("admin")), db: Database = Depends(get_db),
                    settings=Depends(get_settings)):
    path = backup.path_for(settings, name)
    if not path:
        raise HTTPException(status_code=404)
    db.audit(user, "backup.download", name)
    return FileResponse(path, media_type="application/gzip", filename=name)


@router.post("/settings/backup/file/{name}/delete")
def backup_delete(name: str, user: str = Depends(web_role("admin")), db: Database = Depends(get_db),
                  settings=Depends(get_settings)):
    path = backup.path_for(settings, name)
    if not path:
        raise HTTPException(status_code=404)
    path.unlink()
    db.audit(user, "backup.delete", name)
    return redirect("/settings/backup", msg=f"{name} gelöscht")


# --------------------------------------------------------------------------
# Freigabe neuer Hosts
# --------------------------------------------------------------------------

@router.post("/provisioning/approval")
def approval_setting(enabled: str = Form(""), user: str = Depends(web_role("admin")), db: Database = Depends(get_db)):
    adminops.set_host_approval(db, user, bool(enabled))
    return redirect("/provisioning", msg="Freigabe neuer Hosts " + ("eingeschaltet" if enabled else "ausgeschaltet"))


@router.post("/pending/{pid}/{action}")
def pending_action(pid: str, action: str, user: str = Depends(web_role("admin")), db: Database = Depends(get_db)):
    try:
        host_id, hostname = adminops.pending_action(db, user, pid, action)
    except LookupError:
        raise HTTPException(status_code=404)
    if host_id:
        return redirect(f"/hosts/{host_id}", msg=f"{hostname} freigegeben – Inventar folgt in wenigen Sekunden")
    return redirect("/servers", msg=f"Registrierung von {hostname} abgelehnt")
