"""Weboberfläche rund um die App: Geräte (eigene und alle), Apple Push (APNs) einrichten.

Das Koppeln (QR-Code) steht auf der Seite „Mein Konto“ (web.account).
"""

from __future__ import annotations

from fastapi import APIRouter, Depends, Form, HTTPException, Request
from fastapi.responses import HTMLResponse

from . import appdevices, apppush
from .db import Database
from .deps import get_db, require_web_user, web_role
from .web import redirect, render
from .plural import count as pl_count

router = APIRouter(include_in_schema=False)


@router.post("/account/devices/{device_id}/revoke")
def account_device_revoke(device_id: int, user: str = Depends(require_web_user), db: Database = Depends(get_db)):
    if not appdevices.revoke(db, device_id, user, username=user):
        raise HTTPException(status_code=404)
    return redirect("/account", msg="Gerät abgemeldet")


@router.get("/settings/devices", response_class=HTMLResponse)
def devices_page(request: Request, user: str = Depends(web_role("admin")), db: Database = Depends(get_db)):
    devices = [appdevices.describe(db, d) for d in appdevices.list_devices(db)]
    return render(request, "app_devices.html", devices=devices, push=apppush.masked(apppush.load(db)),
                  push_active=apppush.active(apppush.load(db)))


@router.post("/settings/devices/{device_id}/revoke")
def device_revoke(device_id: int, user: str = Depends(web_role("admin")), db: Database = Depends(get_db)):
    if not appdevices.revoke(db, device_id, f"{user} (Admin)"):
        raise HTTPException(status_code=404)
    return redirect("/settings/devices", msg="Gerät abgemeldet")


@router.get("/settings/notifications/app-push", response_class=HTMLResponse)
def app_push_page(request: Request, user: str = Depends(web_role("admin")), db: Database = Depends(get_db)):
    cfg = apppush.load(db)
    with_push = db.one("SELECT COUNT(*) AS n FROM devices WHERE apns_token != ''")["n"]
    return render(request, "app_push.html", cfg=apppush.masked(cfg), missing=apppush.missing(cfg),
                  active=apppush.active(cfg), with_push=with_push,
                  devices=db.one("SELECT COUNT(*) AS n FROM devices")["n"])


@router.post("/settings/notifications/app-push")
def app_push_save(team_id: str = Form(""), key_id: str = Form(""), bundle_id: str = Form(""),
                  private_key: str = Form(""), enabled: str = Form(""), action: str = Form("save"),
                  user: str = Depends(web_role("admin")), db: Database = Depends(get_db)):
    try:
        apppush.save(db, user, {"team_id": team_id, "key_id": key_id, "bundle_id": bundle_id,
                                "private_key": private_key, "enabled": bool(enabled)})
    except ValueError as e:
        return redirect("/settings/notifications/app-push", err=str(e))
    if action == "test":
        try:
            res = apppush.send_test(db, user)
        except ValueError as e:
            return redirect("/settings/notifications/app-push", err=str(e))
        if res["errors"]:
            return redirect("/settings/notifications/app-push", err="Test fehlgeschlagen: " + "; ".join(res["errors"]))
        return redirect("/settings/notifications/app-push", msg=f"Testmitteilung an {pl_count(res['sent'], 'Gerät|Geräte')} gesendet")
    return redirect("/settings/notifications/app-push", msg="Gespeichert")
