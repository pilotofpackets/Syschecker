"""Web-Oberfläche: CIS-Abgleich (Flotte, Prüfinhalt, Einstellungen) und die Aktionen am Reiter „CIS“ eines Hosts."""

from __future__ import annotations

from fastapi import APIRouter, Depends, Form, HTTPException, Request
from fastapi.responses import HTMLResponse

from . import cis
from .api_cis import import_upload, scan_all, start_download
from .db import Database
from .deps import get_db, require_web_user, web_role
from .permissions import require_host
from .web import redirect, render
from .plural import count as pl_count

router = APIRouter(include_in_schema=False)


@router.get("/cis", response_class=HTMLResponse)
def cis_page(request: Request, user: str = Depends(require_web_user), db: Database = Depends(get_db)):
    hosts = cis.fleet(db)
    scores = [h["score"] for h in hosts if h.get("score") is not None]
    exc = db.query("SELECT e.host_id, e.rule, e.reason, e.created_by, e.created_at, h.hostname FROM cis_exceptions e "
                   "LEFT JOIN hosts h ON h.id = e.host_id ORDER BY e.host_id = '' DESC, h.hostname, e.rule")
    running = db.one("SELECT id, status, message FROM tasks WHERE kind = 'cis_content' ORDER BY id DESC LIMIT 1")
    return render(request, "cis.html", hosts=hosts, average=round(sum(scores) / len(scores)) if scores else None,
                  top=cis.top_failing(db, 20), content=cis.content(db), cfg=cis.config(db), exceptions=exc,
                  last_task=running, loading=cis._lock.locked(), PRODUCT_NAMES=cis.PRODUCT_NAMES,
                  PROFILE_NAMES=cis.PROFILE_NAMES)


@router.post("/hosts/{host_id}/cis/scan")
def host_cis_scan(host_id: str, user: str = Depends(web_role("operator")), db: Database = Depends(get_db)):
    host = db.get_host(host_id)
    if not host:
        raise HTTPException(status_code=404)
    require_host(db, user, host_id)
    try:
        jid = cis.start_scan(db, host, user)
    except ValueError as e:
        return redirect(f"/hosts/{host_id}?tab=cis", err=str(e))
    return redirect(f"/hosts/{host_id}?tab=cis", msg=f"CIS-Abgleich gestartet (Job #{jid}) – dauert einige Minuten")


@router.post("/hosts/{host_id}/cis/exception")
def host_cis_exception(request: Request, host_id: str, rule: str = Form(...), reason: str = Form(""),
                       remove: str = Form(""), all: str = Form(""), show: str = Form("open"),
                       user: str = Depends(web_role("operator")), db: Database = Depends(get_db)):
    if not db.get_host(host_id):
        raise HTTPException(status_code=404)
    require_host(db, user, host_id)
    back = f"/hosts/{host_id}?tab=cis&show={show if show in ('open', 'manual', 'exceptions', 'all') else 'open'}"
    from .deps import current_user
    from .db import has_role
    scope = ""
    if all:
        me = current_user(request) or {}
        if not has_role(me.get("role"), "admin"):
            return redirect(back, err="Ausnahmen für alle Hosts darf nur ein Admin eintragen")
    else:
        scope = host_id
    try:
        if remove:
            cis.remove_exception(db, scope, rule, user)
        else:
            cis.set_exception(db, scope, rule, reason, user)
    except ValueError as e:
        return redirect(back + f"&rule={rule}", err=str(e))
    return redirect(back, msg="Ausnahme aufgehoben" if remove else "Ausnahme eingetragen – die Regel zählt nicht mehr")


@router.post("/cis/scan-all")
def cis_scan_all_web(user: str = Depends(web_role("operator")), db: Database = Depends(get_db)):
    n = scan_all(db, user)
    return redirect("/cis", msg=f"CIS-Abgleich für {pl_count(n, 'Maschine|Maschinen')} gestartet" if n else None,
                    err=None if n else "Keine Maschine, die jetzt geprüft werden kann")


@router.post("/cis/exception/remove")
def cis_exception_remove_web(request: Request, host_id: str = Form(""), rule: str = Form(...),
                             user: str = Depends(web_role("operator")), db: Database = Depends(get_db)):
    from .deps import current_user
    from .db import has_role
    me = current_user(request) or {}
    if not host_id and not has_role(me.get("role"), "admin"):
        raise HTTPException(status_code=403, detail="Nur ein Admin")
    if host_id:
        require_host(db, user, host_id)
    cis.remove_exception(db, host_id, rule, user)
    return redirect("/cis#ausnahmen", msg="Ausnahme aufgehoben")


@router.post("/cis/settings")
def cis_settings_web(level: int = Form(1), workstation_for_clients: str = Form(""), auto: str = Form(""),
                     interval_days: int = Form(7), hour: int = Form(2), version: str = Form(""), url: str = Form(""),
                     user: str = Depends(web_role("admin")), db: Database = Depends(get_db)):
    try:
        cfg = cis.save_config(db, level, bool(workstation_for_clients), bool(auto), interval_days, hour, version, url)
    except ValueError as e:
        return redirect("/cis#einstellungen", err=str(e))
    db.audit(user, "cis.settings", f"Level {cfg['level']}, alle {cfg['interval_days']} Tage, Inhalt {cfg['version']}")
    return redirect("/cis#einstellungen", msg="Gespeichert")


@router.post("/cis/content/download")
def cis_download_web(user: str = Depends(web_role("admin")), db: Database = Depends(get_db)):
    try:
        start_download(db, user)
    except ValueError as e:
        return redirect("/cis#einstellungen", err=str(e))
    return redirect("/cis#einstellungen", msg="Prüfinhalt wird geladen (~175 MB) – Fortschritt unter Jobs → Server")


@router.post("/cis/content/upload")
async def cis_upload_web(request: Request, user: str = Depends(web_role("admin")), db: Database = Depends(get_db)):
    form = await request.form()
    up = form.get("file")
    if not hasattr(up, "read") or not getattr(up, "filename", ""):
        return redirect("/cis#einstellungen", err="Bitte eine Datei auswählen")
    try:
        res = await import_upload(db, up, user)
    except HTTPException as e:
        return redirect("/cis#einstellungen", err=str(e.detail))
    names = ", ".join(cis.PRODUCT_NAMES.get(p["product"], p["product"]) for p in res["products"])
    return redirect("/cis#einstellungen", msg=f"Prüfinhalt übernommen: {names}")


@router.post("/cis/content/remove")
def cis_remove_web(product: str = Form(...), user: str = Depends(web_role("admin")), db: Database = Depends(get_db)):
    cis.remove_content(db, product, user)
    return redirect("/cis#einstellungen", msg="Prüfinhalt entfernt")
