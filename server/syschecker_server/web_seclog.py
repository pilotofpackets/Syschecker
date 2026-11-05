"""Web und API: Sicherheitsprotokolle der Hosts (fehlgeschlagene Anmeldungen, Konten, Admin-Rechte, Schadsoftware …)."""

from __future__ import annotations

import time
from typing import Any

from fastapi import APIRouter, Body, Depends, HTTPException, Request
from fastapi.responses import HTMLResponse

from . import seclog
from .db import Database
from .deps import api_role, get_db, require_web_user, web_role
from .web import redirect, render

router = APIRouter(include_in_schema=False)
api = APIRouter(prefix="/api/v1", tags=["seclog"])
RANGES = {"1": "24 Stunden", "7": "7 Tage", "30": "30 Tage"}


def _check(kind: str, days: str) -> None:
    if kind and kind not in seclog.KINDS:
        raise HTTPException(status_code=400, detail="kind: " + ", ".join(seclog.KINDS))
    if days not in RANGES:
        raise HTTPException(status_code=400, detail="days: 1, 7 oder 30")


@router.get("/seclog", response_class=HTMLResponse)
def seclog_page(request: Request, host_id: str = "", kind: str = "", days: str = "1",
                user: str = Depends(require_web_user), db: Database = Depends(get_db)):
    _check(kind, days)
    since = int(time.time()) - int(days) * 86400
    host = db.get_host(host_id) if host_id else None
    counts = seclog.counts(db, since)
    serious = sum(n for k, n in counts.items() if seclog.KINDS.get(k, ("", ""))[1] == "critical")
    return render(request, "seclog.html", rows=seclog.entries(db, host_id, kind, since, 1000), host=host,
                  kind=kind, days=days, RANGES=RANGES, counts=counts, serious=serious, cfg=seclog.config(db),
                  ICONS=seclog.ICONS, HINTS=seclog.HINTS)


@router.post("/settings/seclog")
async def settings_save(request: Request, user: str = Depends(web_role("admin")), db: Database = Depends(get_db)):
    form = await request.form()
    try:
        seclog.save_config(db, {"enabled": form.get("enabled") == "1", "forward": form.get("forward") == "1",
                                "keep_days": form.get("keep_days") or 30,
                                "failed_threshold": form.get("failed_threshold") or 10}, user)
    except ValueError as e:
        return redirect("/seclog#settings", err=str(e))
    return redirect("/seclog#settings", msg="Gespeichert")


@api.get("/seclog")
def api_seclog(host_id: str = "", kind: str = "", days: str = "1", limit: int = 500,
               user: str = Depends(api_role("viewer")), db: Database = Depends(get_db)):
    """Sicherheitsprotokoll-Einträge der Hosts (neueste zuerst). Filter: host_id, kind, days (1, 7, 30)."""
    _check(kind, days)
    return seclog.entries(db, host_id, kind, int(time.time()) - int(days) * 86400, limit)


@api.get("/settings/seclog")
def api_settings(user: str = Depends(api_role("admin")), db: Database = Depends(get_db)):
    """Einstellungen: sammeln an/aus, an die Log-Weiterleitung geben, Aufbewahrung, Schwelle für Fehlanmeldungen."""
    return {**seclog.config(db), "kinds": {k: v[0] for k, v in seclog.KINDS.items()}}


@api.put("/settings/seclog")
def api_settings_put(body: dict[str, Any] = Body(...), user: str = Depends(api_role("admin")),
                     db: Database = Depends(get_db)):
    """Teiländerung, z. B. {"forward": false} oder {"failed_threshold": 20}."""
    try:
        return seclog.save_config(db, body, user)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
