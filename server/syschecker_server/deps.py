"""Gemeinsame FastAPI-Abhängigkeiten: DB-Zugriff und Authentifizierung."""

from __future__ import annotations

import hmac

from fastapi import Depends, HTTPException, Request

from . import i18n, usertz
from .config import Settings
from .db import Database, has_role
from .security import hash_token, verify_session

SESSION_COOKIE = "syschecker_session"
MFA_COOKIE = "syschecker_mfa"


class MfaSetupRequired(Exception):
    """2FA ist für die Rolle Pflicht, aber noch nicht eingerichtet (-> Redirect zum Konto)."""


class LoginRequired(Exception):
    """Wird in Web-Routen ausgelöst, wenn keine gültige Session besteht (-> Redirect zum Login)."""


def get_db(request: Request) -> Database:
    return request.app.state.db


def get_settings(request: Request) -> Settings:
    return request.app.state.settings


def _bearer(request: Request) -> str | None:
    auth = request.headers.get("authorization", "")
    if auth.lower().startswith("bearer "):
        return auth[7:].strip()
    return None


def current_user(request: Request) -> dict | None:
    """Angemeldeter Benutzer aus dem Session-Cookie (None, wenn ungültig/abgelaufen/deaktiviert)."""
    if hasattr(request.state, "user"):
        return request.state.user
    user = None
    cookie = request.cookies.get(SESSION_COOKIE)
    payload = verify_session(cookie, request.app.state.session_secret) if cookie else None
    if payload and ":" in payload:
        username, _, gen = payload.rpartition(":")
        row = request.app.state.db.get_user(username)
        if row and request.app.state.db.user_active(row) and str(row["session_gen"]) == gen:
            user = {"username": row["username"], "role": row["role"], "email": row["email"],
                    "mfa_method": row["mfa_method"], "theme": row.get("theme") or "",
                    "language": row.get("language") or "", "timezone": row.get("timezone") or ""}
            req = request.app.state.db.get_setting("mfa_required_role") or ""
            user["source"] = row.get("source") or "local"
            # SSO: der zweite Faktor liegt beim Identity Provider
            user["mfa_setup_required"] = bool(req) and has_role(row["role"], req) and not row["mfa_method"] \
                and user["source"] != "oidc"
    request.state.user = user
    i18n.remember(request, user)
    usertz.remember(request, user)
    return user


def session_user(request: Request) -> str | None:
    user = current_user(request)
    return user["username"] if user else None


# Was ein Feed-Token der App (ohne Face ID lesbar: Hintergrundabruf, Push-Erweiterungen) darf – sonst nichts
FEED_PATHS = frozenset({"/api/v1/app/feed", "/api/v1/app/stream", "/api/v1/app/device"})


def api_user(request: Request) -> dict:
    """Admin-API: `Authorization: Bearer <API-Token>` (Rolle admin) oder Session-Cookie."""
    token = _bearer(request)
    if token and token.startswith("sc_"):
        db = request.app.state.db
        ident = db.api_token_identity(token, request.client.host if request.client else "")
        if not ident:
            raise HTTPException(status_code=401, detail="API-Token ungültig, abgelaufen oder widerrufen",
                                headers={"WWW-Authenticate": "Bearer"})
        if ident.get("scope") == "feed" and not (request.method == "GET" and request.url.path in FEED_PATHS):
            raise HTTPException(status_code=403, detail="Token darf nur den Meldungs-Feed lesen")
        req = db.get_setting("mfa_required_role") or ""
        row = db.get_user(ident["username"])
        i18n.remember(request, row or {"language": ""})
        usertz.remember(request, row)
        if req and row and has_role(row["role"], req) and not row["mfa_method"]:
            raise HTTPException(status_code=403, detail="Zwei-Faktor-Anmeldung des Kontos muss zuerst eingerichtet "
                                                        "werden")
        return ident
    if token and hmac.compare_digest(token, request.app.state.api_token):
        if request.app.state.db.get_setting("global_api_token_disabled") == "1":
            raise HTTPException(status_code=401, detail="Globales API-Token ist deaktiviert – persönliches Token nutzen")
        i18n.remember(request, {"language": ""})
        return {"username": "api", "role": "admin"}
    user = current_user(request)
    if user and user.get("mfa_setup_required"):
        raise HTTPException(status_code=403, detail="Zwei-Faktor-Anmeldung muss zuerst eingerichtet werden")
    if user:
        return user
    raise HTTPException(status_code=401, detail="Nicht angemeldet", headers={"WWW-Authenticate": "Bearer"})


def api_role(role: str):
    """Abhängigkeit für die Admin-API: liefert den Benutzernamen, wenn die Rolle reicht."""
    def dep(request: Request) -> str:
        user = api_user(request)
        if not has_role(user["role"], role):
            raise HTTPException(status_code=403, detail=f"Rolle '{role}' erforderlich")
        return user["username"]
    return dep


require_admin = api_role("viewer")  # Lesezugriff auf die API (Name aus Kompatibilitätsgründen)


def web_role(role: str):
    """Abhängigkeit für Web-Routen: Login erzwingen und Rolle prüfen; liefert den Benutzernamen."""
    def dep(request: Request) -> str:
        user = current_user(request)
        if not user:
            raise LoginRequired()
        if user.get("mfa_setup_required") and not request.url.path.startswith("/account"):
            raise MfaSetupRequired()
        if not has_role(user["role"], role):
            raise HTTPException(status_code=403, detail=f"Dafür ist die Rolle '{role}' nötig")
        return user["username"]
    return dep


require_web_user = web_role("viewer")


def require_agent(request: Request, db: Database = Depends(get_db)) -> dict:
    token = _bearer(request)
    if not token:
        raise HTTPException(status_code=401, detail="Agent-Token fehlt")
    host = db.host_by_token(hash_token(token))
    if not host:
        pending = db.pending_by_token(hash_token(token))
        if pending:
            return {"id": pending["id"], "hostname": pending["hostname"], "pending": True}
        raise HTTPException(status_code=401, detail="Unbekannter Agent-Token")
    return host
