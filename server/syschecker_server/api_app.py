"""REST-API für die App (iPhone/iPad, später Android): Anmeldung, Geräte, Meldungs-Feed, Stream, Apple Push.

Spezifikation und Ablauf: docs/app.md. Alles andere nutzt die App über die normale API mit dem Geräte-Token.
"""

from __future__ import annotations

import asyncio
import json
import time

from fastapi import APIRouter, Body, Depends, HTTPException, Request
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import JSONResponse, StreamingResponse
from pydantic import BaseModel, Field

from . import __version__, appdevices, apppush, auth_ext, i18n, mfa
from .db import Database
from .deps import api_role, api_user, get_db, get_settings
from .security import slow_down

router = APIRouter(prefix="/api/v1", tags=["app"])
ADMIN = api_role("admin")
STREAM_MAX_SECONDS = 3600          # danach baut der Client die Verbindung neu auf (Last-Event-ID)
STREAM_POLL = 2.0
STREAM_PING = 25.0


def _ip(request: Request) -> str:
    return request.client.host if request.client else ""


def _device(request: Request, ident: dict, db: Database) -> dict:
    dev = appdevices.by_token(db, ident.get("token_id"))
    if not dev:
        raise HTTPException(status_code=404, detail="Kein App-Gerät – nur mit dem Token einer angemeldeten App")
    appdevices.touch(db, dev, _ip(request))
    return dev


def _device_token(request: Request, ident: dict, db: Database) -> dict:
    dev = _device(request, ident, db)
    if dev["token_id"] != ident.get("token_id"):
        raise HTTPException(status_code=403, detail="Nur mit dem Geräte-Token")
    return dev


# --------------------------------------------------------------------------
# Öffentlich
# --------------------------------------------------------------------------

@router.get("/app/info")
def app_info(request: Request, db: Database = Depends(get_db), settings=Depends(get_settings)):
    """Ohne Anmeldung: Name, Version, Anmeldewege und Push-Möglichkeiten des Servers sowie der Fingerabdruck der
    internen CA (für das Koppeln der App)."""
    acfg = auth_ext.config(db)
    return {"name": "syschecker", "version": __version__, "api": 1,
            "public_url": (settings.public_url or str(request.base_url)).rstrip("/"),
            "login": {"local": True, "ldap": bool(acfg["ldap_enabled"]), "oidc": bool(acfg.get("oidc_enabled"))},
            "push": {"apns": apppush.active(apppush.load(db)), "local_push": True},
            "ca_sha256": appdevices.ca_fingerprint(settings)}


# --------------------------------------------------------------------------
# Anmeldung
# --------------------------------------------------------------------------

class LoginRequest(BaseModel):
    username: str = Field(min_length=1, max_length=128)
    password: str = Field(min_length=1, max_length=1024)
    otp: str | None = Field(None, max_length=64)
    device_name: str = Field(min_length=1, max_length=80)
    platform: str = "ios"
    model: str | None = Field(None, max_length=60)
    app_version: str | None = Field(None, max_length=40)


def _fail(status: int, detail: str, **extra) -> JSONResponse:
    return JSONResponse({"detail": detail, **extra}, status_code=status)


@router.post("/auth/login")
def auth_login(req: LoginRequest, request: Request, db: Database = Depends(get_db), settings=Depends(get_settings)):
    """Anmeldung der App wie im Web (lokal oder LDAP, zweiter Faktor, Konto- und Adresssperre, Audit-Log).
    Ohne `otp` und mit 2FA: 401 mit `mfa_required` (bei E-Mail wird der Code jetzt verschickt). Liefert ein
    Geräte-Token (Rechte wie im Web) und ein Feed-Token (nur Meldungen), beide 90 Tage, gleitend verlängert."""
    from .web import _count_failure, send_mfa_mail, check_credentials
    row, error, status, extra = check_credentials(request, db, settings, req.username, req.password, via="App")
    if not row:
        return _fail(status, error, **extra)
    ip = _ip(request)
    if (row.get("source") or "local") == "oidc":
        return _fail(403, "SSO-Konten können sich in der App noch nicht anmelden")
    if not row["mfa_method"] and mfa.required_for(db, row["role"]):
        return _fail(403, "Zwei-Faktor-Anmeldung ist Pflicht – bitte zuerst in der Weboberfläche einrichten "
                          "(Mein Konto)")
    if row["mfa_method"]:
        code = (req.otp or "").strip()
        if not code:
            if row["mfa_method"] == "email":
                problem = send_mfa_mail(request, row)
                if problem:
                    return _fail(502, f"{problem}. Nutze einen Wiederherstellungscode oder wende dich an einen Admin.",
                                 mfa_required="email")
            return _fail(401, "Code des zweiten Faktors erforderlich", mfa_required=row["mfa_method"])
        if not mfa.verify_second_factor(db, row["username"], code):
            slow_down()
            db.audit(row["username"], "login.mfa_failed", f"{ip} (App)")
            _count_failure(request, db, row, settings, ip)
            return _fail(401, "Code ungültig", mfa_required=row["mfa_method"])
    db.touch_login(row["username"])
    db.ip_login_ok(row["username"], ip)
    db.audit(row["username"], "login", f"{ip} (App: {req.device_name.strip()[:80]})")
    return appdevices.register(db, row, req.device_name, req.platform, req.model or "", req.app_version or "", ip)


@router.post("/auth/logout")
def auth_logout(request: Request, ident: dict = Depends(api_user), db: Database = Depends(get_db)):
    """Meldet dieses Gerät ab: Geräte- und Feed-Token werden widerrufen."""
    dev = _device_token(request, ident, db)
    appdevices.revoke(db, dev["id"], ident["username"])
    return {"ok": True}


# --------------------------------------------------------------------------
# Gerät
# --------------------------------------------------------------------------

@router.get("/app/device")
def device_get(request: Request, ident: dict = Depends(api_user), db: Database = Depends(get_db)):
    """Das eigene Gerät mit Push-Einstellungen (auch mit dem Feed-Token)."""
    return appdevices.describe(db, _device(request, ident, db), ident.get("token_id"))


@router.patch("/app/device")
def device_patch(request: Request, body: dict = Body(...), ident: dict = Depends(api_user),
                 db: Database = Depends(get_db)):
    """Name, App-Version, Push (an/aus, Ereignisarten, Mindest-Schwere, `push_clients`: auch Clients) und APNs-Gerätetoken (`apns_token` als Hex,
    leer = abmelden; `apns_env` sandbox|production). Nur mit dem Geräte-Token."""
    dev = _device_token(request, ident, db)
    try:
        dev = appdevices.update(db, dev, body)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    return appdevices.describe(db, dev, ident.get("token_id"))


@router.get("/app/events")
def event_kinds(ident: dict = Depends(api_user)):
    """Ereignisarten für die Push-Einstellungen der App (Bezeichnung, Schwere, Voreinstellung)."""
    return appdevices.kinds(ident["role"])


@router.get("/account/devices")
def account_devices(ident: dict = Depends(api_user), db: Database = Depends(get_db)):
    """Eigene App-Geräte; `current` = das Gerät des aufrufenden Tokens."""
    return [appdevices.describe(db, d, ident.get("token_id")) for d in appdevices.list_devices(db, ident["username"])]


@router.delete("/account/devices/{device_id}")
def account_device_revoke(device_id: int, ident: dict = Depends(api_user), db: Database = Depends(get_db)):
    if not appdevices.revoke(db, device_id, ident["username"], username=ident["username"]):
        raise HTTPException(status_code=404, detail="Gerät nicht gefunden")
    return {"ok": True}


@router.get("/devices")
def devices_all(user: str = Depends(ADMIN), db: Database = Depends(get_db)):
    """Alle App-Geräte aller Benutzer."""
    return [appdevices.describe(db, d) for d in appdevices.list_devices(db)]


@router.delete("/devices/{device_id}")
def device_revoke_any(device_id: int, user: str = Depends(ADMIN), db: Database = Depends(get_db)):
    if not appdevices.revoke(db, device_id, f"{user} (Admin)"):
        raise HTTPException(status_code=404, detail="Gerät nicht gefunden")
    return {"ok": True}


@router.get("/account/pairing")
def account_pairing(request: Request, ident: dict = Depends(api_user), settings=Depends(get_settings)):
    """Inhalt des QR-Codes zum Koppeln der App (Adresse, Fingerabdruck der internen CA)."""
    return appdevices.pairing(settings, str(request.base_url))


# --------------------------------------------------------------------------
# Meldungen
# --------------------------------------------------------------------------

@router.get("/app/feed")
def app_feed(request: Request, after: int | None = None, limit: int = 50, ident: dict = Depends(api_user),
             db: Database = Depends(get_db)):
    """Ereignisse für die App (aufsteigend). `after` = `last_id` des vorigen Aufrufs; ohne: die letzten `limit`.
    Kontoereignisse nur für Admins. Auch mit dem Feed-Token."""
    dev = appdevices.by_token(db, ident.get("token_id"))
    if dev:
        appdevices.touch(db, dev, _ip(request))
    return appdevices.feed(db, ident["role"], after, limit)


@router.get("/app/stream")
async def app_stream(request: Request, after: int | None = None, ident: dict = Depends(api_user),
                     db: Database = Depends(get_db)):
    """Server-Sent Events für die Local-Push-Erweiterung (Firmen-WLAN) und die App im Vordergrund: nur Ereignisse,
    die zu den Push-Einstellungen des Geräts passen. Alle 25 s ein Kommentar als Lebenszeichen; nach einer Stunde
    endet der Strom, der Client verbindet sich mit `Last-Event-ID` neu."""
    dev = await run_in_threadpool(_device, request, ident, db)
    lang = i18n.current()                                  # Sprache der Anfrage (Accept-Language) für den ganzen Strom
    header = request.headers.get("last-event-id", "")
    cursor = int(header) if header.isdigit() else after
    if cursor is None:
        cursor = (await run_in_threadpool(db.one, "SELECT MAX(id) AS m FROM app_events"))["m"] or 0

    def poll(last: int, device_id: int) -> tuple[dict | None, list[dict]]:
        device = db.one("SELECT d.*, u.role, u.disabled, u.expires_at FROM devices d JOIN users u ON u.username = d.username "
                        "WHERE d.id = ?", (device_id,))
        if not device or not db.user_active(device):
            return None, []
        db.execute("UPDATE devices SET stream_seen = ? WHERE id = ?", (int(time.time()), device_id))
        rows = db.query("SELECT * FROM app_events WHERE id > ? ORDER BY id LIMIT 200", (last,))
        return device, rows

    async def events():
        last, started, ping = cursor, time.monotonic(), time.monotonic()
        yield "retry: 5000\n\n"
        while time.monotonic() - started < STREAM_MAX_SECONDS:
            if await request.is_disconnected():
                break
            device, rows = await run_in_threadpool(poll, last, dev["id"])
            if device is None:
                break                                              # Gerät abgemeldet oder Konto gesperrt
            for e in rows:
                last = e["id"]
                if appdevices.visible(e, device["role"]) and appdevices.wanted(device, e):
                    data = json.dumps(i18n.translate(appdevices._event_out(e), lang), ensure_ascii=False)
                    yield f"id: {e['id']}\nevent: event\ndata: {data}\n\n"
            if time.monotonic() - ping >= STREAM_PING:
                ping = time.monotonic()
                yield ": ping\n\n"
            await asyncio.sleep(STREAM_POLL)

    return StreamingResponse(events(), media_type="text/event-stream",
                             headers={"Cache-Control": "no-store", "X-Accel-Buffering": "no"})


# --------------------------------------------------------------------------
# Apple Push (Einstellungen)
# --------------------------------------------------------------------------

@router.get("/settings/app-push")
def app_push_get(user: str = Depends(ADMIN), db: Database = Depends(get_db)):
    """APNs-Zugang (Team-ID, Key-ID, Bundle-ID; der Schlüssel wird nie zurückgegeben, nur `key_set`)."""
    return apppush.masked(apppush.load(db))


@router.put("/settings/app-push")
def app_push_put(body: dict = Body(...), user: str = Depends(ADMIN), db: Database = Depends(get_db)):
    """`private_key` = Inhalt der .p8-Datei; leer lässt den gespeicherten Schlüssel unverändert."""
    try:
        return apppush.save(db, user, body)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))


@router.post("/settings/app-push/test")
def app_push_test(user: str = Depends(ADMIN), db: Database = Depends(get_db)):
    """Testmitteilung an alle eigenen Geräte mit aktivierten Push-Mitteilungen."""
    try:
        return apppush.send_test(db, user)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
