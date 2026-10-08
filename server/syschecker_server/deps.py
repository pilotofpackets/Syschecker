"""Gemeinsame FastAPI-Abhängigkeiten: DB-Zugriff und Authentifizierung."""

from __future__ import annotations

import hmac

from fastapi import Depends, HTTPException, Request

from .config import Settings
from .db import Database
from .security import hash_token, verify_session

SESSION_COOKIE = "syschecker_session"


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


def session_user(request: Request) -> str | None:
    cookie = request.cookies.get(SESSION_COOKIE)
    if not cookie:
        return None
    return verify_session(cookie, request.app.state.session_secret)


def require_admin(request: Request) -> str:
    """Admin-API: Session-Cookie oder `Authorization: Bearer <API-Token>`."""
    token = _bearer(request)
    if token and hmac.compare_digest(token, request.app.state.api_token):
        return "api"
    user = session_user(request)
    if user:
        return user
    raise HTTPException(status_code=401, detail="Nicht angemeldet", headers={"WWW-Authenticate": "Bearer"})


def require_web_user(request: Request) -> str:
    user = session_user(request)
    if not user:
        raise LoginRequired()
    return user


def require_agent(request: Request, db: Database = Depends(get_db)) -> dict:
    token = _bearer(request)
    if not token:
        raise HTTPException(status_code=401, detail="Agent-Token fehlt")
    host = db.host_by_token(hash_token(token))
    if not host:
        raise HTTPException(status_code=401, detail="Unbekannter Agent-Token")
    return host
