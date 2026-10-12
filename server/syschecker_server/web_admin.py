"""Web-Oberfläche: Verwaltung (Backups, Freigabe neuer Hosts)."""

from __future__ import annotations

import os
import sqlite3

from fastapi import APIRouter, Depends, Form, HTTPException, Request
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import FileResponse, HTMLResponse

from . import backup, offsite
from .db import Database
from .deps import get_db, get_settings, web_role
from .scheduling import parse_time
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
        h, m = parse_time(time)
    except ValueError as e:
        return redirect("/settings/backup", err=str(e))
    if encrypt not in backup.ENCRYPT_MODES:
        return redirect("/settings/backup", err="Unbekannte Verschlüsselungs-Einstellung")
    if passphrase:
        if passphrase != passphrase2:
            return redirect("/settings/backup", err="Die beiden Passphrasen stimmen nicht überein")
        if len(passphrase) < 12:
            return redirect("/settings/backup", err="Passphrase: mindestens 12 Zeichen")
        db.set_setting("backup_passphrase", passphrase)
        db.audit(user, "backup.passphrase", "neu gesetzt")
    if encrypt != "off" and len(backup.passphrase(db)) < 12:
        return redirect("/settings/backup", err="Zum Verschlüsseln zuerst eine Passphrase eintragen (mind. 12 Zeichen)")
    db.set_setting("backup_encrypt", encrypt)
    db.set_setting("backup_enabled", "1" if enabled else "0")
    db.set_setting("backup_time", f"{h:02d}:{m:02d}")
    db.set_setting("backup_keep_days", str(max(1, min(keep_days, 3650))))
    db.audit(user, "backup.settings", f"{'an' if enabled else 'aus'} {h:02d}:{m:02d}, {keep_days} Tage, "
                                      f"Verschlüsselung {encrypt}")
    return redirect("/settings/backup", msg="Gespeichert")


@router.post("/settings/backup/now")
def backup_now(user: str = Depends(web_role("admin")), db: Database = Depends(get_db), settings=Depends(get_settings)):
    try:
        info = backup.create_backup(db, settings, f"manuell ({user})")
    except (OSError, RuntimeError, sqlite3.Error) as e:
        db.set_setting("backup_last_result", f"Fehler: {e}")
        return redirect("/settings/backup", err=f"Backup fehlgeschlagen: {e}")
    db.audit(user, "backup.create", info["name"])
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
    try:
        if action == "keyscan":
            key = await run_in_threadpool(offsite.sftp_host_key, cfg["sftp_host"], int(cfg["sftp_port"]))
            cfg["sftp_known_host"] = key
            offsite.save_config(db, {**cfg, **{k: "" for k in offsite.SECRETS}})
            return redirect("/settings/backup#offsite", msg="Server-Schlüssel übernommen – bitte mit dem Server vergleichen: "
                                                            + key.split()[-2] + " " + key.split()[-1][:24] + "…")
        if action == "test":
            return redirect("/settings/backup#offsite", msg=await run_in_threadpool(offsite.test, db))
        if action == "copy_latest":
            latest = backup.list_backups(settings)
            if not latest:
                return redirect("/settings/backup#offsite", err="Noch kein Backup vorhanden")
            result = await run_in_threadpool(offsite.copy_backup, db, settings, latest[0]["name"])
            return redirect("/settings/backup#offsite", **({"err": result} if result.startswith("Fehler")
                                                           else {"msg": result or "Kopie ist ausgeschaltet"}))
    except (offsite.OffsiteError, OSError) as e:
        return redirect("/settings/backup#offsite", err=f"{e}")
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
    db.set_setting("host_approval", "1" if enabled else "0")
    db.audit(user, "host_approval", "an" if enabled else "aus")
    return redirect("/provisioning", msg="Freigabe neuer Hosts " + ("eingeschaltet" if enabled else "ausgeschaltet"))


@router.post("/pending/{pid}/{action}")
def pending_action(pid: str, action: str, user: str = Depends(web_role("admin")), db: Database = Depends(get_db)):
    p = next((x for x in db.list_pending() if x["id"] == pid), None)
    if not p or action not in ("approve", "reject"):
        raise HTTPException(status_code=404)
    if action == "approve":
        host_id = db.approve_pending(pid)
        db.create_job(host_id, "refresh", {}, created_by=user)    # Inventar sofort statt erst in 5 min
        db.audit(user, "host.approve", p["hostname"])
        return redirect(f"/hosts/{host_id}", msg=f"{p['hostname']} freigegeben – Inventar folgt in wenigen Sekunden")
    db.reject_pending(pid)
    db.audit(user, "host.reject", p["hostname"])
    return redirect("/", msg=f"Registrierung von {p['hostname']} abgelehnt")
