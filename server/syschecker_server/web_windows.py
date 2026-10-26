"""Windows: Verwaltung → Windows (Reiter Domäne & neue VMs, Template vorbereiten, Agent), Downloads für das
Template und die Einrichtungs-API, über die sich neue Windows-VMs mit ihrem Bauplan-Token ihre Einrichtung holen."""

from __future__ import annotations

import re
from pathlib import Path

from fastapi import APIRouter, Body, Depends, HTTPException, Request
from fastapi.responses import HTMLResponse, PlainTextResponse, Response

from . import i18n, signing, windows
from .db import Database
from .deps import api_role, get_db, get_settings, require_web_user, web_role
from .provisioning import base_url, ca_pem
from .web import redirect, render

router = APIRouter(include_in_schema=False)
api = APIRouter(prefix="/api/v1", tags=["windows"])
PS1 = "text/plain; charset=utf-8"


@router.get("/settings/windows", response_class=HTMLResponse)
def windows_page(request: Request, user: str = Depends(web_role("admin")), db: Database = Depends(get_db)):
    return render(request, "windows_settings.html", tab="settings", cfg=windows.masked(windows.config(db)))


@router.get("/settings/windows/template", response_class=HTMLResponse)
def windows_template_page(request: Request, user: str = Depends(web_role("admin")), db: Database = Depends(get_db)):
    return render(request, "windows_template.html", tab="template", EDITIONS=windows.EDITIONS,
                  server=base_url(request))


@router.get("/settings/windows/agent", response_class=HTMLResponse)
def windows_agent_page(request: Request, user: str = Depends(web_role("admin"))):
    return render(request, "windows_agent.html", tab="agent", server=base_url(request))


@router.post("/settings/windows")
async def windows_save(request: Request, user: str = Depends(web_role("admin")), db: Database = Depends(get_db)):
    form = await request.form()
    try:
        cfg = windows.save_config(db, form)
    except windows.WindowsError as e:
        return redirect("/settings/windows", err=str(e))
    db.audit(user, "windows.settings", f"Domäne {cfg['domain'] or '–'}, Konto {cfg['join_user'] or '–'}")
    return redirect("/settings/windows", msg="Gespeichert")


def _edition(edition: str) -> str:
    if edition not in windows.EDITIONS:
        raise HTTPException(status_code=404, detail="Edition: win11 oder server")
    return edition


@router.get("/windows/prepare-template.ps1")
def prepare_download(request: Request, edition: str = "server", user: str = Depends(require_web_user),
                     db: Database = Depends(get_db)):
    return _prepare(request, edition, db)


def _prepare(request: Request, edition: str, db: Database) -> Response:
    cfg = windows.config(db)
    text = windows.prepare_template_ps1(_edition(edition), base_url(request), ca_pem(request), cfg["timezone"],
                                        cfg["client_admin"])
    # UTF-8 mit BOM: Windows PowerShell 5.1 liest Umlaute sonst falsch
    return Response(("﻿" + i18n.script(text)).encode("utf-8"), media_type=PS1, headers={
        "Content-Disposition": f'attachment; filename="prepare-template-{edition}.ps1"'})


@router.get("/windows/unattend.xml")
def unattend_download(edition: str = "server", user: str = Depends(require_web_user), db: Database = Depends(get_db)):
    return _unattend(edition, db)


@api.get("/windows/prepare-template.ps1", response_class=PlainTextResponse)
def api_prepare_download(request: Request, edition: str = "server", user: str = Depends(api_role("viewer")),
                         db: Database = Depends(get_db)):
    """Skript, das eine Windows-VM als Vorlage vorbereitet (edition: win11 oder server) – wie der Download unter
    Verwaltung → Windows → Template vorbereiten."""
    return _prepare(request, edition, db)


@api.get("/windows/unattend.xml", response_class=PlainTextResponse)
def api_unattend_download(edition: str = "server", user: str = Depends(api_role("viewer")),
                          db: Database = Depends(get_db)):
    """Antwortdatei für sysprep (edition: win11 oder server) – wie der Download unter
    Verwaltung → Windows → Template vorbereiten."""
    return _unattend(edition, db)


def _unattend(edition: str, db: Database) -> Response:
    cfg = windows.config(db)
    return Response(i18n.script(windows.unattend_xml(_edition(edition), cfg["timezone"], cfg["client_admin"])),
                    media_type="application/xml", headers={
                        "Content-Disposition": f'attachment; filename="unattend-{edition}.xml"'})


@router.get("/windows/install-agent.ps1")
def install_agent_download(request: Request):
    """Installationsskript des Windows-Agents (öffentlich wie install.sh – enthält kein Geheimnis)."""
    text = windows.install_agent_ps1(base_url(request), ca_pem(request),
                                     signing.windows_release(request.app.state.settings)["pubkey"])
    return Response(("\ufeff" + i18n.script(text)).encode("utf-8"), media_type=PS1)


@router.get("/windows/syschecker-agent.ps1")
def agent_download(settings=Depends(get_settings)):
    """Windows-Agent – byte-genau wie signiert (die Datei trägt ihr UTF-8-BOM selbst)."""
    path = Path(settings.agent_dir) / signing.WIN_AGENT_FILE
    if not path.is_file():
        raise HTTPException(status_code=404, detail="Agent-Datei nicht gefunden (SYSCHECKER_AGENT_DIR prüfen)")
    return Response(path.read_bytes(), media_type=PS1)


@router.get("/windows/agent-version")
def agent_version(settings=Depends(get_settings)):
    """Aktuelle Version des Windows-Agents (für das GPO-Skript; öffentlich, kein Geheimnis)."""
    return {"version": signing.windows_release(settings).get("version") or ""}


@router.get("/windows/syschecker-agent.ps1.sig")
def agent_signature(settings=Depends(get_settings)):
    """Ed25519-Signatur (Base64) des Windows-Agents – derselbe Schlüssel wie beim Linux-Agent."""
    rel = signing.windows_release(settings)
    if not rel["sig"]:
        raise HTTPException(status_code=404, detail=rel["error"] or "keine Signatur")
    return PlainTextResponse(rel["sig"] + "\n")


@router.post("/package-catalog/windows")
async def program_save(request: Request, user: str = Depends(web_role("admin")), db: Database = Depends(get_db)):
    form = await request.form()
    try:
        key = windows.save_program(db, form)
    except windows.WindowsError as e:
        return redirect("/package-catalog#windows", err=str(e))
    db.audit(user, "wincatalog.save", key)
    return redirect("/package-catalog#windows", msg=f"{key} im Windows-Programmkatalog")


@router.post("/package-catalog/windows/delete")
async def program_delete(request: Request, user: str = Depends(web_role("admin")), db: Database = Depends(get_db)):
    key = str((await request.form()).get("key") or "")
    windows.delete_program(db, key)
    db.audit(user, "wincatalog.delete", key)
    return redirect("/package-catalog#windows", msg=f"{key} aus dem Windows-Programmkatalog entfernt")


# --------------------------------------------------------------------------
# Einrichtungs-API für neue Windows-VMs (Anmeldung: Einmal-Token des Bauplans)
# --------------------------------------------------------------------------

def _plan_for(db: Database, token: str) -> dict:
    row = db.plan_by_token(str(token or ""))
    if not row or (row["plan"] or {}).get("os") != "windows":
        raise HTTPException(status_code=403, detail="Ungültiges oder verbrauchtes Bauplan-Token")
    return row


@api.post("/windows/setup", response_class=PlainTextResponse)
def windows_setup(request: Request, body: dict = Body(...), db: Database = Depends(get_db)):
    """Einrichtungsskript (PowerShell) für die VM mit diesem Bauplan-Token. Wird nach Neustarts erneut geholt,
    bis die Einrichtung fertig ist. Enthält ggf. das Passwort des Domänen-Beitrittskontos."""
    row = _plan_for(db, body.get("token"))
    name = re.sub(r"[^A-Za-z0-9-]", "", str(body.get("hostname") or ""))[:20]
    db.plan_log(row["id"], f"Windows-VM {name or '?'} holt ihre Einrichtung ab")
    return PlainTextResponse(i18n.script(windows.setup_ps1(db, row["plan"])), media_type=PS1)


@api.post("/windows/setup/log")
def windows_setup_log(request: Request, body: dict = Body(...), db: Database = Depends(get_db)):
    """Fortschritt der Einrichtung ins Bauplan-Protokoll; Schritt „fertig“ schließt sie ab."""
    row = _plan_for(db, body.get("token"))
    step = re.sub(r"[\r\n]", " ", str(body.get("step") or ""))[:40]
    msg = re.sub(r"[\r\n]+", " ", str(body.get("message") or ""))[:400]
    ok = bool(body.get("ok"))
    if step == "fertig":
        managed = (row["plan"] or {}).get("managed")
        db.plan_log(row["id"], f"Windows: {msg}", None if managed else ("eingerichtet" if ok else "fehlgeschlagen"))
        if not managed:
            db.consume_plan_token(row["id"], body.get("token"))      # ohne Agent: Token hat seinen Zweck erfüllt
        if not ok and getattr(request.app.state, "notifier", None):
            request.app.state.notifier.emit("job_failed", f"Windows-Einrichtung {row['plan']['hostname']}: Fehler",
                                            msg, {"hostname": row["plan"]["hostname"]})
    else:
        db.plan_log(row["id"], f"Windows {step}: {'' if ok else 'FEHLER – '}{msg}")
    return {"ok": True}
