"""Web und API: Clients (Arbeitsplätze, Laptops) – eigene Seite, Einstellungen, Rolle je Host."""

from __future__ import annotations

import time
from typing import Any

from fastapi import APIRouter, Body, Depends, Form, HTTPException, Request
from fastapi.responses import HTMLResponse, Response
from pydantic import BaseModel

from . import clients, enrollment, i18n, push, windows
from .api import host_status
from .db import Database
from .deps import api_role, get_db, get_settings, require_web_user, web_role
from .permissions import require_host
from .provisioning import base_url, ca_pem
from .web import redirect, render

router = APIRouter(include_in_schema=False)
api = APIRouter(prefix="/api/v1", tags=["clients"])
FILTERS = {"": "alle", "connected": "verbunden", "away": "nicht verbunden", "orphaned": "verwaist",
           "security": "mit Sicherheitsupdates", "vulns": "mit Lücken", "reboot": "Neustart nötig",
           "windows": "Windows", "macos": "macOS", "linux": "Linux"}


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
              "macos": h["os_id"] == "macos", "linux": h["os_id"] not in ("windows", "macos")}.get(flt, True)
        if ok:
            rows.append(h)
    rows.sort(key=lambda h: (not h["orphaned"], -(h["last_seen"] or 0)))
    return rows


@router.get("/clients", response_class=HTMLResponse)
def clients_page(request: Request, filter: str = "", user: str = Depends(require_web_user),
                 db: Database = Depends(get_db), settings=Depends(get_settings)):
    from . import gitprojects
    filter = filter if filter in FILTERS else ""
    rows = client_list(db, settings.offline_after, filter)
    git_behind = gitprojects.behind_count(db)
    for h in rows:
        h["git_behind"] = git_behind.get(h["id"], 0)
    return render(request, "clients.html", rows=rows, flt=filter,
                  FILTERS=FILTERS, cfg=clients.config(db), cstats=clients.stats(db, settings.offline_after))


@router.get("/settings/clients", response_class=HTMLResponse)
def clients_settings_page(request: Request, user: str = Depends(web_role("admin")), db: Database = Depends(get_db)):
    return render(request, "settings_clients.html", cfg=clients.config(db))


@router.post("/settings/clients")
@router.post("/clients/settings")                      # alte Adresse (Formular früher auf der Clients-Seite)
async def clients_settings(request: Request, user: str = Depends(web_role("admin")), db: Database = Depends(get_db)):
    form = dict(await request.form())
    for key in ("auto_agent_update", "ad_auto_approve"):
        form.setdefault(key, "")
    try:
        clients.save_config(db, form, user)
    except ValueError as e:
        return redirect("/settings/clients", err=str(e))
    return redirect("/settings/clients", msg="Gespeichert – Rollen neu bestimmt")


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


def _linux_oneliner(request: Request, token: str) -> str:
    return f"curl -fsSL '{base_url(request)}/install.sh?token={token}' | sudo sh"


def _macos_oneliner(request: Request, token: str) -> str:
    from .macos import oneliner
    return oneliner(base_url(request), token)


@router.get("/clients/gpo", response_class=HTMLResponse)
def gpo_page(request: Request, user: str = Depends(web_role("admin")), db: Database = Depends(get_db)):
    token = enrollment.client_token(db)
    return render(request, "clients_gpo.html", token=token, server=base_url(request), cfg=clients.config(db),
                  oneliner=_linux_oneliner(request, token), mac_oneliner=_macos_oneliner(request, token))


@router.get("/clients/gpo/syschecker-gpo.ps1")
def gpo_download(request: Request, user: str = Depends(web_role("admin")), db: Database = Depends(get_db)):
    db.audit(user, "clients.gpo_script", "heruntergeladen")
    text = windows.gpo_script(base_url(request), enrollment.client_token(db), ca_pem(request))
    return Response(("\ufeff" + i18n.script(text)).encode("utf-8"), media_type="text/plain; charset=utf-8",
                    headers={"Content-Disposition": 'attachment; filename="syschecker-gpo.ps1"'})


@router.post("/clients/token/rotate")
def gpo_rotate(user: str = Depends(web_role("admin")), db: Database = Depends(get_db)):
    enrollment.rotate_client(db, user)
    return redirect("/clients/gpo", msg="Neues Client-Token – GPO-Skript neu herunterladen und austauschen")


def _push_page(request: Request, db: Database, **ctx):
    return render(request, "clients_push.html", pub=push.keypair(db)[1], pushes=push.list_pushes(db), **ctx)


@router.get("/clients/push", response_class=HTMLResponse)
def push_page(request: Request, device: int = 0, user: str = Depends(web_role("operator")),
              db: Database = Depends(get_db)):
    d = db.one("SELECT * FROM discovered_devices WHERE id = ?", (device,)) if device else None
    return _push_page(request, db, f={"address": (d or {}).get("ip") or "", "port": 22, "user": "",
                                      "device_id": device or ""}, keys=None, device=d)


@router.post("/clients/push/hostkey", response_class=HTMLResponse)
async def push_hostkey(request: Request, user: str = Depends(web_role("operator")), db: Database = Depends(get_db)):
    form = await request.form()
    f = {k: str(form.get(k) or "").strip() for k in ("address", "port", "user", "device_id")}
    try:
        keys = push.host_keys(f["address"], int(f["port"] or 22))
    except (push.PushError, ValueError, OSError) as e:
        return redirect("/clients/push" + (f"?device={f['device_id']}" if f["device_id"] else ""), err=str(e))
    return _push_page(request, db, f=f, keys=keys, device=None)


@router.post("/clients/push")
async def push_start(request: Request, user: str = Depends(web_role("operator")), db: Database = Depends(get_db)):
    form = await request.form()
    try:
        pid = push.start(db, base_url(request), ca_pem(request), str(form.get("address") or ""),
                         int(form.get("port") or 22), str(form.get("user") or "").strip(),
                         str(form.get("host_key") or ""), str(form.get("password") or ""),
                         form.get("use_key") == "1", user, int(form.get("device_id") or 0) or None)
    except (push.PushError, ValueError) as e:
        return redirect("/clients/push", err=str(e))
    return redirect("/clients/push", msg=f"SSH-Push #{pid} läuft – Ergebnis unten (Seite neu laden)")


@router.post("/clients/push/key/rotate")
def push_key_rotate(user: str = Depends(web_role("admin")), db: Database = Depends(get_db)):
    push.rotate_key(db, user)
    return redirect("/clients/push", msg="Neuer syschecker-Schlüssel – auf den Clients in authorized_keys tauschen")


# --------------------------------------------------------------------------
# API
# --------------------------------------------------------------------------

@api.get("/clients/enroll")
def api_client_enroll(request: Request, user: str = Depends(api_role("admin")), db: Database = Depends(get_db)):
    """Client-Token und wie man es nutzt: GPO-Skript (Windows), Einzeiler (Linux, macOS – auch als MDM-Skript)."""
    token = enrollment.client_token(db)
    return {"token": token, "gpo_script_url": f"{base_url(request)}/api/v1/clients/gpo-script",
            "linux_oneliner": _linux_oneliner(request, token), "macos_oneliner": _macos_oneliner(request, token),
            "macos_install_url": f"{base_url(request)}/macos/install.sh"}


@api.get("/clients/gpo-script")
def api_gpo_script(request: Request, user: str = Depends(api_role("admin")), db: Database = Depends(get_db)):
    """GPO-Startskript (PowerShell, UTF-8 mit BOM) mit Server-Adresse, Client-Token und ggf. interner CA."""
    db.audit(user, "clients.gpo_script", "API")
    text = windows.gpo_script(base_url(request), enrollment.client_token(db), ca_pem(request))
    return Response(("\ufeff" + i18n.script(text)).encode("utf-8"), media_type="text/plain; charset=utf-8",
                    headers={"Content-Disposition": 'attachment; filename="syschecker-gpo.ps1"'})


@api.post("/clients/token/rotate")
def api_rotate(user: str = Depends(api_role("admin")), db: Database = Depends(get_db)):
    """Neues Client-Token (bisheriges wird ungültig; registrierte Hosts sind nicht betroffen)."""
    return {"token": enrollment.rotate_client(db, user)}


@api.get("/clients")
def api_clients(filter: str = "", user: str = Depends(api_role("viewer")), db: Database = Depends(get_db),
                settings=Depends(get_settings)):
    """Clients mit Status (online | away = nicht verbunden), zuletzt gesehen und verwaist. Filter: connected, away,
    orphaned, security, vulns, reboot, windows, macos, linux."""
    if filter not in FILTERS:
        raise HTTPException(status_code=400, detail="filter: " + ", ".join(k for k in FILTERS if k))
    keys = ("id", "hostname", "fqdn", "os_id", "os_pretty", "primary_ip", "agent_version", "status", "orphaned",
            "last_seen", "update_count", "held_count", "security_count", "vuln_count", "reboot_required", "baseline_score",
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
    nach, Tage), reboot_warn (Neustart-Vorwarnung, Minuten), reconnect_delay (Minuten nach dem Wiederkommen, bis
    ein in der Pause fälliger Job läuft; 0 = sofort), auto_agent_update, ad_auto_approve."""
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


# -- SSH-Push ----------------------------------------------------------------

@api.get("/clients/push/key")
def api_push_key(user: str = Depends(api_role("operator")), db: Database = Depends(get_db)):
    """Öffentlicher SSH-Schlüssel von syschecker (für authorized_keys auf den Linux-Clients)."""
    return {"public_key": push.keypair(db)[1]}


class HostKeyRequest(BaseModel):
    address: str
    port: int = 22


@api.post("/clients/push/hostkey")
def api_push_hostkey(req: HostKeyRequest, user: str = Depends(api_role("operator"))):
    """Server-Schlüssel des Ziels (ssh-keyscan) mit Fingerprint – zum Bestätigen vor dem Push."""
    try:
        return push.host_keys(req.address, req.port)
    except (push.PushError, OSError) as e:
        raise HTTPException(status_code=400, detail=str(e))


class PushRequest(BaseModel):
    address: str
    port: int = 22
    user: str                         # root oder ein Benutzer mit sudo
    host_key: str                     # bestätigter Server-Schlüssel („ssh-ed25519 AAAA…“)
    use_key: bool = True              # mit dem syschecker-Schlüssel anmelden
    password: str = ""                # sonst/zusätzlich: Passwort (Anmeldung und sudo), wird nicht gespeichert
    device_id: int | None = None      # Eintrag aus „Gefundene Geräte“ (optional)


@api.post("/clients/push")
def api_push(req: PushRequest, request: Request, user: str = Depends(api_role("operator")),
             db: Database = Depends(get_db)):
    """Linux-Agent per SSH installieren (im Hintergrund); Ergebnis unter GET /clients/pushes/{id}."""
    try:
        pid = push.start(db, base_url(request), ca_pem(request), req.address, req.port, req.user, req.host_key,
                         req.password, req.use_key, user, req.device_id)
    except push.PushError as e:
        raise HTTPException(status_code=400, detail=str(e))
    return {"id": pid, "status": "running"}


@api.post("/clients/push/key/rotate")
def api_push_key_rotate(user: str = Depends(api_role("admin")), db: Database = Depends(get_db)):
    """Neuen syschecker-SSH-Schlüssel für den SSH-Push erzeugen; danach auf den Clients in authorized_keys tauschen.
    Liefert den neuen öffentlichen Schlüssel."""
    push.rotate_key(db, user)
    return api_push_key(user, db)


@api.get("/clients/pushes")
def api_pushes(limit: int = 50, user: str = Depends(api_role("viewer")), db: Database = Depends(get_db)):
    return push.list_pushes(db, max(1, min(limit, 500)))


@api.get("/clients/pushes/{push_id}")
def api_push_get(push_id: int, user: str = Depends(api_role("viewer")), db: Database = Depends(get_db)):
    row = db.one("SELECT id, address, port, username, device_id, status, exit_code, output, created_by, created_at, "
                 "finished_at FROM client_pushes WHERE id = ?", (push_id,))
    if not row:
        raise HTTPException(status_code=404, detail="SSH-Push nicht gefunden")
    return row
