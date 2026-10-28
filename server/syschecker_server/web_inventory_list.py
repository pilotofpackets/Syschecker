"""Web und API: Inventar-Aufstellung (Hardware, Seriennummer, OS, Support-Ende, Inventarnummer, Garantie) mit Export
und CSV-Import der von Hand gepflegten Felder."""

from __future__ import annotations

import json
from typing import Any

from fastapi import APIRouter, Body, Depends, HTTPException, Request
from fastapi.responses import HTMLResponse, Response

from . import inventory
from .db import Database
from .deps import api_role, get_db, get_settings, require_web_user, web_role
from .permissions import require_host
from .web import redirect, render

router = APIRouter(include_in_schema=False)
api = APIRouter(prefix="/api/v1", tags=["inventory"])
ROLES = {"": "alle", "server": "Server", "client": "Clients"}
OSES = {"": "alle", "linux": "Linux", "windows": "Windows", "macos": "macOS"}


def _check(role: str, os_family: str) -> None:
    if role not in ROLES or os_family not in OSES:
        raise HTTPException(status_code=400, detail="role: server|client, os: linux|windows|macos")


@router.get("/inventory", response_class=HTMLResponse)
def inventory_page(request: Request, role: str = "", os: str = "", q: str = "", user: str = Depends(require_web_user),
                   db: Database = Depends(get_db), settings=Depends(get_settings)):
    _check(role, os)
    items = inventory.rows(db, settings, role, os, q)
    return render(request, "inventory_list.html", items=items, s=inventory.summary(items), role=role, os_f=os, q=q,
                  INV_ROLES=ROLES, OSES=OSES, COLUMNS=inventory.COLUMNS)


@router.get("/inventory.csv")
def inventory_csv(role: str = "", os: str = "", q: str = "", user: str = Depends(require_web_user),
                  db: Database = Depends(get_db), settings=Depends(get_settings)):
    _check(role, os)
    db.audit(user, "export.inventory", "csv")
    return Response(inventory.to_csv(inventory.rows(db, settings, role, os, q)), media_type="text/csv; charset=utf-8",
                    headers={"Content-Disposition": 'attachment; filename="inventar.csv"'})


@router.post("/inventory/{host_id}/asset")
async def asset_save(request: Request, host_id: str, user: str = Depends(web_role("operator")),
                     db: Database = Depends(get_db)):
    require_host(db, user, host_id)
    form = await request.form()
    try:
        inventory.set_asset(db, host_id, {k: form.get(k) or "" for k in ("inventory_no", "purchase_date",
                                                                          "warranty_until", "location", "contact")}, user)
    except ValueError as e:
        return redirect("/inventory", err=str(e))
    return redirect("/inventory", msg="Gespeichert")


@router.post("/inventory/import")
async def asset_import(request: Request, user: str = Depends(web_role("admin")), db: Database = Depends(get_db)):
    form = await request.form()
    up = form.get("file")
    text = (await up.read()).decode("utf-8", "replace") if hasattr(up, "read") else str(form.get("text") or "")
    try:
        res = inventory.import_csv(db, text, user)
    except ValueError as e:
        return redirect("/inventory#import", err=str(e))
    msg = f"{res['updated']} Rechner aktualisiert"
    if res["not_found"]:
        msg += f"; nicht gefunden: {', '.join(res['not_found'][:10])}"
    return redirect("/inventory#import", msg=msg, err="; ".join(res["errors"][:5]) or None)


# --------------------------------------------------------------------------
# API
# --------------------------------------------------------------------------

@api.get("/inventory")
def api_inventory(role: str = "", os: str = "", q: str = "", format: str = "json",
                  user: str = Depends(api_role("viewer")), db: Database = Depends(get_db),
                  settings=Depends(get_settings)):
    """Inventar aller Rechner (Filter role, os, Suche q). format=csv: Tabelle wie die Seite (Semikolon, Excel)."""
    _check(role, os)
    items = inventory.rows(db, settings, role, os, q)
    if format == "csv":
        return Response(inventory.to_csv(items), media_type="text/csv; charset=utf-8",
                        headers={"Content-Disposition": 'attachment; filename="inventar.csv"'})
    return {"summary": json.loads(json.dumps(inventory.summary(items), default=str)), "items": items}


@api.patch("/hosts/{host_id}/asset")
def api_asset(host_id: str, body: dict[str, Any] = Body(...), user: str = Depends(api_role("operator")),
              db: Database = Depends(get_db)):
    """Inventarnummer, Anschaffung, Garantie bis (JJJJ-MM-TT), Standort, Ansprechpartner setzen."""
    require_host(db, user, host_id)
    try:
        return inventory.set_asset(db, host_id, body, user)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))


@api.post("/inventory/import")
def api_import(body: dict[str, Any] = Body(...), user: str = Depends(api_role("admin")),
               db: Database = Depends(get_db)):
    """{"csv": "Name;Inventarnummer;Anschaffung;Garantie bis;Standort\\npc-0815;INV-123;2024-03-01;2027-03-01;Raum 2"}
    – zugeordnet über Name oder Seriennummer."""
    try:
        return inventory.import_csv(db, str(body.get("csv") or ""), user)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
