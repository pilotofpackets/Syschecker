"""Web-Oberfläche: Verwaltung (Backups)."""

from __future__ import annotations

import sqlite3

from fastapi import APIRouter, Depends, Form, HTTPException, Request
from fastapi.responses import FileResponse, HTMLResponse

from . import backup
from .db import Database
from .deps import get_db, get_settings, web_role
from .scheduling import parse_time
from .web import redirect, render

router = APIRouter(include_in_schema=False)


@router.get("/settings/backup", response_class=HTMLResponse)
def backup_page(request: Request, user: str = Depends(web_role("admin")), db: Database = Depends(get_db),
                settings=Depends(get_settings)):
    return render(request, "backup.html", cfg=backup.config(db), backups=backup.list_backups(settings),
                  last=int(db.get_setting("backup_last") or 0), last_result=db.get_setting("backup_last_result") or "",
                  directory=str(backup.backup_dir(settings)))


@router.post("/settings/backup")
def backup_settings(enabled: str = Form(""), time: str = Form("02:30"), keep_days: int = Form(14),
                    user: str = Depends(web_role("admin")), db: Database = Depends(get_db)):
    try:
        h, m = parse_time(time)
    except ValueError as e:
        return redirect("/settings/backup", err=str(e))
    db.set_setting("backup_enabled", "1" if enabled else "0")
    db.set_setting("backup_time", f"{h:02d}:{m:02d}")
    db.set_setting("backup_keep_days", str(max(1, min(keep_days, 3650))))
    db.audit(user, "backup.settings", f"{'an' if enabled else 'aus'} {h:02d}:{m:02d}, {keep_days} Tage")
    return redirect("/settings/backup", msg="Gespeichert")


@router.post("/settings/backup/now")
def backup_now(user: str = Depends(web_role("admin")), db: Database = Depends(get_db), settings=Depends(get_settings)):
    try:
        info = backup.create_backup(db, settings, f"manuell ({user})")
    except (OSError, RuntimeError, sqlite3.Error) as e:
        db.set_setting("backup_last_result", f"Fehler: {e}")
        return redirect("/settings/backup", err=f"Backup fehlgeschlagen: {e}")
    db.audit(user, "backup.create", info["name"])
    return redirect("/settings/backup", msg=f"Backup erstellt: {info['name']}")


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
