"""Web und API: Clients (Arbeitsplätze, Laptops) – eigene Seite, Einstellungen, Rolle je Host."""

from __future__ import annotations

import time
from typing import Any

from fastapi import APIRouter, Body, Depends, Form, HTTPException, Request
from fastapi.responses import HTMLResponse
from pydantic import BaseModel

from . import clients
from .api import host_status
from .db import Database
from .deps import api_role, get_db, get_settings, require_web_user, web_role
from .permissions import require_host
from .web import redirect, render

router = APIRouter(include_in_schema=False)
api = APIRouter(prefix="/api/v1", tags=["clients"])
FILTERS = {"": "alle", "connected": "verbunden", "away": "nicht verbunden", "orphaned": "verwaist",
           "security": "mit Sicherheitsupdates", "vulns": "mit Lücken", "reboot": "Neustart nötig",
           "windows": "Windows", "linux": "Linux"}


def client_list(db: Database, offline_after: int, flt: str = "", at: float | None = None) -> list[dict]:
    at = at or time.time()
    orphan = clients.config(db)["orphan_days"] * 86400
    rows = []
    for h in db.list_hosts():
        if h.get("role") != "client" or not h.get("last_report"):
            continue
        h["status"] = host_status(h, offline_after)
        h["orphaned"] = at - (h["last_seen"] or 0) > orphan
        ok = {"": True, "connected": h["status"] == "online", "away": h["status"] == "away",
              "orphaned": h["orphaned"], "security": bool(h["security_count"]), "vulns": bool(h["vuln_count"]),
              "reboot": bool(h["reboot_required"]), "windows": h["os_id"] == "windows",
              "linux": h["os_id"] != "windows"}.get(flt, True)
        if ok:
            rows.append(h)
    rows.sort(key=lambda h: (not h["orphaned"], -(h["last_seen"] or 0)))
    return rows


@router.get("/clients", response_class=HTMLResponse)
def clients_page(request: Request, filter: str = "", user: str = Depends(require_web_user),
                 db: Database = Depends(get_db), settings=Depends(get_settings)):
    return render(request, "clients.html", rows=client_list(db, settings.offline_after, filter), flt=filter,
                  FILTERS=FILTERS, cfg=clients.config(db), cstats=clients.stats(db, settings.offline_after))


@router.post("/clients/settings")
async def clients_settings(request: Request, user: str = Depends(web_role("admin")), db: Database = Depends(get_db)):
    form = dict(await request.form())
    for key in ("auto_agent_update", "ad_auto_approve"):
        form.setdefault(key, "")
    try:
        clients.save_config(db, form, user)
    except ValueError as e:
        return redirect("/clients", err=str(e))
    return redirect("/clients", msg="Gespeichert – Rollen neu bestimmt")


@router.post("/hosts/{host_id}/role")
def host_role(host_id: str, role: str = Form(...), user: str = Depends(web_role("operator")),
              db: Database = Depends(get_db)):
    if not db.get_host(host_id):
        raise HTTPException(status_code=404)
    require_host(db, user, host_id)
    try:
        new = clients.set_role(db, host_id, role, user)
    except ValueError as e:
        return redirect(f"/hosts/{host_id}", err=str(e))
    return redirect(f"/hosts/{host_id}", msg=f"Rolle: {clients.ROLES[new]}" + (" (automatisch)" if role == "auto"
                                                                                  else ""))


# --------------------------------------------------------------------------
# API
# --------------------------------------------------------------------------

@api.get("/clients")
def api_clients(filter: str = "", user: str = Depends(api_role("viewer")), db: Database = Depends(get_db),
                settings=Depends(get_settings)):
    """Clients mit Status (online | away = nicht verbunden), zuletzt gesehen und verwaist. Filter: connected, away,
    orphaned, security, vulns, reboot, windows, linux."""
    if filter not in FILTERS:
        raise HTTPException(status_code=400, detail="filter: " + ", ".join(k for k in FILTERS if k))
    keys = ("id", "hostname", "fqdn", "os_id", "os_pretty", "primary_ip", "agent_version", "status", "orphaned",
            "last_seen", "update_count", "security_count", "vuln_count", "reboot_required", "baseline_score",
            "role_manual")
    return [{k: h.get(k) for k in keys} for h in client_list(db, settings.offline_after, filter)]


@api.get("/clients/stats")
def api_client_stats(user: str = Depends(api_role("viewer")), db: Database = Depends(get_db),
                     settings=Depends(get_settings)):
    """Kennzahlen der Clients (wie die Kacheln auf der Übersicht)."""
    return clients.stats(db, settings.offline_after)


@api.get("/settings/clients")
def api_client_settings(user: str = Depends(api_role("viewer")), db: Database = Depends(get_db)):
    return clients.config(db)


@api.put("/settings/clients")
def api_client_settings_put(body: dict[str, Any] = Body(...), user: str = Depends(api_role("admin")),
                            db: Database = Depends(get_db)):
    """networks (Client-Netze, je Zeile/Komma ein CIDR), orphan_days (verwaist nach, Tage), job_days (Jobs verfallen
    nach, Tage), reboot_warn (Neustart-Vorwarnung, Minuten), auto_agent_update, ad_auto_approve."""
    try:
        return clients.save_config(db, body, user)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))


class RoleRequest(BaseModel):
    role: str                          # server | client | auto


@api.post("/hosts/{host_id}/role", tags=["hosts"])
def api_host_role(host_id: str, req: RoleRequest, user: str = Depends(api_role("operator")),
                  db: Database = Depends(get_db)):
    """Rolle setzen (server/client) oder wieder automatisch bestimmen lassen (auto)."""
    if not db.get_host(host_id):
        raise HTTPException(status_code=404, detail="Host nicht gefunden")
    require_host(db, user, host_id)
    try:
        role = clients.set_role(db, host_id, req.role, user)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    return {"host_id": host_id, "role": role, "manual": req.role != "auto"}
