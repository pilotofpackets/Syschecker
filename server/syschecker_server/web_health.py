"""Web-Oberfläche: Betriebszustand (Speicherplatz, Dienste, Zertifikate, Last/RAM) und Grenzwerte."""

from __future__ import annotations

import json

from fastapi import APIRouter, Depends, Form, HTTPException, Request
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import HTMLResponse

from . import health
from .db import Database
from .deps import get_db, require_web_user, web_role
from .permissions import require_host
from .web import redirect, render

router = APIRouter(include_in_schema=False)


@router.get("/health", response_class=HTMLResponse)
def health_page(request: Request, kind: str = "", user: str = Depends(require_web_user),
                db: Database = Depends(get_db)):
    rows = health.fleet_issues(db)
    counts = {k: sum(1 for r in rows if r["kind"] == k) for k in health.KINDS}
    if kind in health.KINDS:
        rows = [r for r in rows if r["kind"] == kind]
    return render(request, "health.html", rows=rows, kind=kind, counts=counts, KINDS=health.KINDS)


@router.get("/certs", response_class=HTMLResponse)
def certs_page(request: Request, q: str = "", user: str = Depends(require_web_user), db: Database = Depends(get_db)):
    certs = health.fleet_certs(db)
    if q:
        ql = q.lower()
        certs = [c for c in certs if ql in (c.get("subject") or "").lower() or ql in c["hostname"].lower()
                 or any(ql in n.lower() for n in c.get("names") or []) or ql in (c.get("issuer") or "").lower()]
    return render(request, "certs.html", certs=certs, q=q, cfg=health.config(db))


@router.post("/hosts/{host_id}/health/ignore")
def health_ignore(host_id: str, key: str = Form(...), ignored: str = Form(""),
                  user: str = Depends(web_role("operator")), db: Database = Depends(get_db)):
    if not db.get_host(host_id):
        raise HTTPException(status_code=404)
    require_host(db, user, host_id)
    health.set_ignored(db, host_id, key[:300], bool(ignored), user)
    db.audit(user, "health.ignore" if ignored else "health.unignore", f"{host_id} {key}")
    return redirect(f"/hosts/{host_id}?tab=health", msg="Wird auf diesem Host nicht mehr gemeldet" if ignored
                    else "Wird wieder gemeldet")


@router.get("/settings/health", response_class=HTMLResponse)
def health_settings(request: Request, user: str = Depends(web_role("admin")), db: Database = Depends(get_db)):
    ignores = db.query("SELECT i.*, h.hostname FROM health_ignores i JOIN hosts h ON h.id = i.host_id "
                       "ORDER BY h.hostname COLLATE NOCASE, i.key")
    return render(request, "health_settings.html", cfg=health.config(db), ignores=ignores)


@router.post("/settings/health")
async def health_settings_save(request: Request, user: str = Depends(web_role("admin")),
                               db: Database = Depends(get_db)):
    try:
        cfg = health.save_config(db, dict(await request.form()))
    except ValueError as e:
        return redirect("/settings/health", err=str(e))
    await run_in_threadpool(health.reevaluate_all, db)       # nicht die Event-Loop blockieren
    db.audit(user, "health.config", json.dumps(cfg)[:500])
    return redirect("/settings/health", msg="Grenzwerte gespeichert – alle Hosts neu bewertet")
