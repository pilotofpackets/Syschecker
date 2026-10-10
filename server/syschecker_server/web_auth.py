"""Web-Oberfläche: Anmeldung über SSO (OpenID Connect) und Einstellungen für LDAP/SSO."""

from __future__ import annotations

import logging
import secrets
import time

from fastapi import APIRouter, Depends, Request
from fastapi.responses import HTMLResponse, RedirectResponse

from . import auth_ext
from .db import ROLES, Database
from .deps import get_db, get_settings, web_role
from .groups import list_groups
from .security import sign_session, verify_session
from .web import _ip_locked_message, _start_session, redirect, render

router = APIRouter(include_in_schema=False)
log = logging.getLogger("syschecker.auth")
FLOW_COOKIE = "syschecker_sso"


def _redirect_uri(request: Request, settings) -> str:
    base = (settings.public_url or str(request.base_url)).rstrip("/")
    return f"{base}/login/sso/callback"


def _fail(request: Request, msg: str):
    return render(request, "login.html", next="/", user=None, error=msg)


@router.get("/login/sso")
def sso_start(request: Request, next: str = "/", db: Database = Depends(get_db), settings=Depends(get_settings)):
    cfg = auth_ext.config(db)
    if not cfg["oidc_enabled"]:
        return redirect("/login")
    try:
        url, flow = auth_ext.oidc_start(cfg, _redirect_uri(request, settings))
    except auth_ext.AuthError as e:
        log.warning("SSO-Start: %s", e)
        return _fail(request, f"SSO gerade nicht möglich: {e}")
    flow["next"] = next if next.startswith("/") and not next.startswith("//") else "/"
    resp = RedirectResponse(url, status_code=303)
    # SameSite=Lax: das Cookie muss beim Rücksprung vom Identity Provider (fremde Seite) mitkommen
    resp.set_cookie(FLOW_COOKIE, sign_session(auth_ext.encode_flow(flow), request.app.state.session_secret, ttl=600),
                    httponly=True, samesite="lax", secure=settings.secure_cookies, max_age=600, path="/login/sso")
    return resp


@router.get("/login/sso/callback")
def sso_callback(request: Request, code: str = "", state: str = "", error: str = "", error_description: str = "",
                 db: Database = Depends(get_db), settings=Depends(get_settings)):
    cfg = auth_ext.config(db)
    ip = request.client.host if request.client else ""
    if not cfg["oidc_enabled"]:
        return redirect("/login")
    if db.ip_locked_until(ip):
        return _fail(request, _ip_locked_message(db.ip_locked_until(ip)))
    payload = verify_session(request.cookies.get(FLOW_COOKIE, ""), request.app.state.session_secret)
    flow = auth_ext.decode_flow(payload or "")
    if error:
        return _fail(request, f"Anmeldung beim Identity Provider abgebrochen: {error_description or error}")
    if not flow or not state or not secrets.compare_digest(state, flow["state"]) or not code:
        db.audit(None, "login.sso_failed", f"{ip}: state ungültig/abgelaufen")
        return _fail(request, "SSO-Anmeldung abgelaufen oder ungültig – bitte erneut versuchen")
    try:
        info = auth_ext.oidc_finish(cfg, _redirect_uri(request, settings), code, flow)
        access = auth_ext.map_access(cfg, info["groups"])
        if not access:
            db.audit(info["username"], "login.denied", f"{ip}: keine freigegebene SSO-Gruppe")
            return _fail(request, "Anmeldung korrekt, aber dein Konto ist in keiner für syschecker freigegebenen "
                                  "Gruppe – wende dich an einen Admin")
        row = auth_ext.provision(db, "oidc", info["username"], info["email"], access)
    except auth_ext.AuthError as e:
        log.warning("SSO-Anmeldung: %s", e)
        db.audit(None, "login.sso_failed", f"{ip}: {e}"[:300])
        return _fail(request, f"SSO-Anmeldung fehlgeschlagen: {e}")
    if row["disabled"]:
        db.audit(row["username"], "login.failed", f"{ip}: Konto deaktiviert")
        return _fail(request, "Dein Konto ist in syschecker deaktiviert")
    resp = _start_session(request, row, flow.get("next") or "/", settings, via_page=True)
    resp.delete_cookie(FLOW_COOKIE, path="/login/sso")
    return resp


@router.get("/settings/auth", response_class=HTMLResponse)
def auth_settings(request: Request, user: str = Depends(web_role("admin")), db: Database = Depends(get_db),
                  settings=Depends(get_settings)):
    users = db.query("SELECT source, COUNT(*) AS n FROM users GROUP BY source")
    return render(request, "auth_settings.html", cfg=auth_ext.masked(auth_ext.config(db)), ROLES=ROLES,
                  host_groups=list_groups(db), redirect_uri=_redirect_uri(request, settings),
                  counts={r["source"]: r["n"] for r in users}, test=None)


@router.post("/settings/auth")
async def auth_save(request: Request, user: str = Depends(web_role("admin")), db: Database = Depends(get_db)):
    form = await request.form()
    try:
        cfg = auth_ext.save_config(db, {k: form.get(k) for k in form.keys()})
    except ValueError as e:
        return redirect("/settings/auth", err=str(e))
    db.audit(user, "auth.config", f"LDAP {'an' if cfg['ldap_enabled'] else 'aus'}, SSO {'an' if cfg['oidc_enabled'] else 'aus'}")
    return redirect("/settings/auth", msg="Gespeichert")


@router.post("/settings/auth/test", response_class=HTMLResponse)
async def auth_test(request: Request, user: str = Depends(web_role("admin")), db: Database = Depends(get_db),
                    settings=Depends(get_settings)):
    form = await request.form()
    cfg = auth_ext.config(db)
    what = form.get("what")
    lines: list[str] = []
    ok = True
    start = time.time()
    try:
        if what == "ldap":
            lines = auth_ext.ldap_test(cfg, str(form.get("username") or "").strip(), str(form.get("password") or ""))
        elif what == "oidc":
            meta = auth_ext.discover(dict(cfg, oidc_issuer=cfg["oidc_issuer"]))
            lines = [f"Aussteller: {meta['issuer']}", f"Anmeldung: {meta['authorization_endpoint']}",
                     f"Token: {meta['token_endpoint']}", f"Userinfo: {meta.get('userinfo_endpoint') or '–'}",
                     f"Rücksprung-Adresse beim IdP eintragen: {_redirect_uri(request, settings)}"]
        else:
            lines = ["Unbekannter Test"]
            ok = False
    except auth_ext.AuthError as e:
        lines.append(f"Fehler: {e}")
        ok = False
    lines.append(f"Dauer: {time.time() - start:.1f} s")
    db.audit(user, "auth.test", f"{what}: {'ok' if ok else 'Fehler'}")
    users = db.query("SELECT source, COUNT(*) AS n FROM users GROUP BY source")
    return render(request, "auth_settings.html", cfg=auth_ext.masked(cfg), ROLES=ROLES, host_groups=list_groups(db),
                  redirect_uri=_redirect_uri(request, settings), counts={r["source"]: r["n"] for r in users},
                  test={"what": what, "ok": ok, "lines": lines})
