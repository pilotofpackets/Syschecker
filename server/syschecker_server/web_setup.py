"""Web und API: Einrichtung Schritt für Schritt (setupwizard.py) und das Hilfe-Center (helpcontent.py)."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import HTMLResponse

from . import helpcontent, i18n, manuals, setupwizard
from .db import Database
from .deps import api_role, current_user, get_db, web_role
from .web import redirect, render

router = APIRouter(include_in_schema=False)
api_router = APIRouter(prefix="/api/v1", tags=["admin"])


@router.get("/setup", response_class=HTMLResponse)
def setup_page(request: Request, user: str = Depends(web_role("admin")), db: Database = Depends(get_db)):
    items = setupwizard.steps(db, request.app.state.settings, user)
    return render(request, "setup.html", steps=items, progress=setupwizard.progress(items),
                  dismissed=setupwizard.dismissed(db))


@router.post("/setup/dismiss")
def setup_dismiss(user: str = Depends(web_role("admin")), db: Database = Depends(get_db)):
    setupwizard.set_dismissed(db, True, user)
    return redirect("/dashboard", msg="Hinweis ausgeblendet – die Einrichtung findest du unter Verwaltung → Einrichtung")


@router.post("/setup/show")
def setup_show(user: str = Depends(web_role("admin")), db: Database = Depends(get_db)):
    setupwizard.set_dismissed(db, False, user)
    return redirect("/setup", msg="Hinweis auf dem Dashboard wieder an")


@api_router.get("/setup")
def api_setup(request: Request, user: str = Depends(api_role("admin")), db: Database = Depends(get_db)):
    """Einrichtung: Schritte mit erkanntem Stand (``done``), optionale Schritte, Fortschritt der Pflichtschritte und
    ob der Hinweis auf dem Dashboard ausgeblendet ist."""
    items = setupwizard.steps(db, request.app.state.settings, user)
    return {"steps": items, "progress": setupwizard.progress(items), "dismissed": setupwizard.dismissed(db)}


@router.get("/help", response_class=HTMLResponse)
def help_page(request: Request, user: str = Depends(web_role("viewer")), db: Database = Depends(get_db)):
    """Hilfe-Center: erste Schritte, alle Bereiche, Begriffe, häufige Fragen (Inhalt: helpcontent.py)."""
    me = current_user(request) or {}
    lang = i18n.remember(request, me)
    setup = None
    if me.get("role") == "admin":
        setup = setupwizard.progress(setupwizard.steps(db, request.app.state.settings, user))
    role = me.get("role") or "viewer"
    return render(request, "help.html", help=helpcontent.center(lang, role), setup=setup,
                  manuals=manuals.index(lang, role))


@router.get("/help/panel", response_class=HTMLResponse)
def help_panel(request: Request, path: str = "/", user: str = Depends(web_role("viewer"))):
    """Inhalt der Hilfe-Seitenleiste zur Seite ``path`` (wird beim Öffnen nachgeladen)."""
    me = current_user(request) or {}
    lang = i18n.remember(request, me)
    return render(request, "_help_panel.html", page_help=helpcontent.for_path(path[:300], lang),
                  manual=manuals.link_for_page(helpcontent.key_for(path[:300]), lang, me.get("role") or "viewer"))


@router.get("/help/handbuch/{slug}", response_class=HTMLResponse)
def manual_page(request: Request, slug: str, user: str = Depends(web_role("viewer"))):
    """Handbuch: eine Anleitung aus docs/ (manuals.py) – ohne Internet und ohne Zugriff auf das Repository."""
    me = current_user(request) or {}
    lang = i18n.remember(request, me)
    role = me.get("role") or "viewer"
    if slug not in manuals.MANUALS:
        raise HTTPException(status_code=404, detail="Diese Anleitung gibt es nicht")
    if not manuals.allowed(slug, role):
        raise HTTPException(status_code=403, detail="Diese Anleitung ist nur für Admins")
    return render(request, "manual.html", doc=manuals.page(slug, lang), manuals=manuals.index(lang, role))
