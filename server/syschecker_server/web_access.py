"""Web-Oberfläche: Dienstzugang auf einem Host prüfen, ansehen, anwenden und entfernen (nur Admins)."""

from __future__ import annotations

from fastapi import APIRouter, Depends, Form, HTTPException, Request
from fastapi.responses import HTMLResponse

from . import serviceaccess
from .db import Database
from .deps import get_db, web_role
from .hostactions import ActionError
from .web import redirect, render
from .web_plans import access_from_form

router = APIRouter(include_in_schema=False)


def _host(db: Database, host_id: str) -> dict:
    host = db.get_host(host_id)
    if not host:
        raise HTTPException(status_code=404)
    return host


@router.post("/service-access/template")
def template_check(template: str = Form(""), user: str = Depends(web_role("admin"))):
    """Vorlage prüfen und die Felder für das Formular zurückgeben. Speichert nichts."""
    try:
        return serviceaccess.parse_template(template)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))


@router.post("/hosts/{host_id}/service-access")
async def access_check(request: Request, host_id: str, user: str = Depends(web_role("admin")),
                       db: Database = Depends(get_db)):
    host = _host(db, host_id)
    form = await request.form()
    back = str(form.get("back") or "")
    page = f"/hosts/{host_id}/service-access/{back}" if back.isdigit() else f"/hosts/{host_id}?tab=accounts"
    try:
        raw = (access_from_form(form) or [{}])[0]
        res = serviceaccess.start_check(db, host, raw, user, raw.pop("packages", None))
    except ValueError as e:
        return redirect(page, err=str(e))
    return redirect(f"/hosts/{host_id}/service-access/{res['check']}")


@router.post("/hosts/{host_id}/service-access/remove")
def access_remove(host_id: str, name: str = Form(""), remove_script: str = Form(""),
                  user: str = Depends(web_role("admin")), db: Database = Depends(get_db)):
    try:
        job_id = serviceaccess.remove(db, _host(db, host_id), name, bool(remove_script), user)
    except ValueError as e:
        return redirect(f"/hosts/{host_id}?tab=accounts", err=str(e))
    return redirect(f"/jobs/{job_id}", msg=f"Dienstzugang {name} wird entfernt")


@router.get("/hosts/{host_id}/service-access/{check_id}", response_class=HTMLResponse)
def access_page(request: Request, host_id: str, check_id: int, user: str = Depends(web_role("admin")),
                db: Database = Depends(get_db)):
    host = _host(db, host_id)
    try:
        c = serviceaccess.get_check(db, host, check_id)
    except ActionError as e:
        return redirect(f"/hosts/{host_id}?tab=accounts", err=str(e))
    return render(request, "service_access.html", host=host, c=c)


@router.post("/hosts/{host_id}/service-access/{check_id}/{what}")
def access_step(host_id: str, check_id: int, what: str, install: str = Form(""),
                user: str = Depends(web_role("admin")), db: Database = Depends(get_db)):
    host = _host(db, host_id)
    page = f"/hosts/{host_id}/service-access/"
    try:
        if what == "apply":
            serviceaccess.apply_check(db, host, check_id, user)
            return redirect(f"{page}{check_id}")
        if what == "recheck":
            return redirect(f"{page}{serviceaccess.recheck(db, host, check_id, user, bool(install))['check']}")
    except ValueError as e:
        return redirect(f"{page}{check_id}", err=str(e))
    raise HTTPException(status_code=404)
