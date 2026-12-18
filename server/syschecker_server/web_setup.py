"""Web und API: Einrichtung Schritt für Schritt (setupwizard.py) und das Hilfe-Center (helpcontent.py)."""

from __future__ import annotations

from fastapi import APIRouter, Depends, Request
from fastapi.responses import HTMLResponse

from . import helpcontent, i18n, setupwizard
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
    return render(request, "help.html", help=helpcontent.center(lang, me.get("role") or "viewer"), setup=setup)


@router.get("/help/panel", response_class=HTMLResponse)
def help_panel(request: Request, path: str = "/", user: str = Depends(web_role("viewer"))):
    """Inhalt der Hilfe-Seitenleiste zur Seite ``path`` (wird beim Öffnen nachgeladen)."""
    lang = i18n.remember(request, current_user(request))
    return render(request, "_help_panel.html", page_help=helpcontent.for_path(path[:300], lang))
