"""Web und API: veraltete Programme (Windows über winget, macOS über den Homebrew-Katalog) – flottenweit."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Body, Depends, HTTPException, Request
from fastapi.responses import HTMLResponse

from . import appupdates
from .db import Database
from .deps import api_role, get_db, require_web_user, web_role
from .permissions import allowed_ids
from .web import redirect, render
from .plural import count as pl_count

router = APIRouter(include_in_schema=False)
api = APIRouter(prefix="/api/v1", tags=["apps"])


def _status(db: Database) -> dict:
    return {"cask_sync": int(db.get_setting("appupdates_cask_sync") or 0),
            "cask_error": db.get_setting("appupdates_cask_error") or "",
            "cask_count": db.one("SELECT COUNT(*) AS n FROM cask_catalog")["n"],
            "macs": db.one("SELECT COUNT(*) AS n FROM hosts WHERE os_id = 'macos'")["n"]}


@router.get("/apps/outdated", response_class=HTMLResponse)
def outdated_page(request: Request, user: str = Depends(require_web_user), db: Database = Depends(get_db)):
    return render(request, "apps_outdated.html", groups=appupdates.by_app(db), cfg=appupdates.config(db),
                  SCOPES=appupdates.SCOPES, st=_status(db))


def _jobs(db: Database, user: str, name: str, jtype: str) -> int:
    """Für alle (erlaubten) Rechner mit diesem veralteten Programm einen Job anlegen."""
    from .api import check_job_for_host, validate_job
    ids = allowed_ids(db, user)
    n = 0
    for r in appupdates.outdated(db):
        if r["name"] != name or (ids is not None and r["host_id"] not in ids):
            continue
        host = db.get_host(r["host_id"])
        try:
            check_job_for_host(host, jtype)
            if jtype == "app_update":
                if not r["app_id"]:
                    continue
                params = validate_job(jtype, {"ids": [r["app_id"]]}, db)
            else:
                params = validate_job(jtype, {"title": "IT-Hinweis: Updates",
                                              "message": appupdates.reminder_text(db, r["host_id"]),
                                              "items": appupdates.reminder_items(db, r["host_id"], only=name)}, db)
        except ValueError:
            continue
        db.create_job(r["host_id"], jtype, params, created_by=user, immediate=True)
        n += 1
    db.audit(user, f"apps.{jtype}", f"{name}: {n} Rechner")
    return n


@router.post("/apps/outdated/update")
async def outdated_update(request: Request, user: str = Depends(web_role("operator")), db: Database = Depends(get_db)):
    name = str((await request.form()).get("name") or "")
    n = _jobs(db, user, name, "app_update")
    return redirect("/apps/outdated", msg=f"{name}: Aktualisierung auf {pl_count(n, 'Windows-Rechner|Windows-Rechnern')} angestoßen")


@router.post("/apps/outdated/remind")
async def outdated_remind(request: Request, user: str = Depends(web_role("operator")), db: Database = Depends(get_db)):
    name = str((await request.form()).get("name") or "")
    n = _jobs(db, user, name, "mac_notify")
    return redirect("/apps/outdated", msg=f"{name}: {n} Mac-Benutzer werden erinnert")


@router.post("/settings/appupdates")
async def settings_save(request: Request, user: str = Depends(web_role("admin")), db: Database = Depends(get_db)):
    form = await request.form()
    try:
        appupdates.save_config(db, {"enabled": form.get("enabled") == "1", "cask_sync": form.get("cask_sync") == "1",
                                    "scope": form.get("scope") or "risky",
                                    "winget_hours": form.get("winget_hours") or appupdates.DEFAULTS["winget_hours"],
                                    "cask_hours": form.get("cask_hours") or appupdates.DEFAULTS["cask_hours"],
                                    "risky_patterns": form.get("risky_patterns") or ""}, user)
    except ValueError as e:
        return redirect("/apps/outdated#settings", err=str(e))
    _rematch(db)
    return redirect("/apps/outdated#settings", msg="Gespeichert")


@router.post("/apps/catalog/sync")
def catalog_sync(user: str = Depends(web_role("admin")), db: Database = Depends(get_db)):
    try:
        n = appupdates.sync_casks(db)
    except (OSError, ValueError) as e:
        return redirect("/apps/outdated#settings", err=f"Homebrew-Katalog nicht abrufbar: {e}")
    _rematch(db)
    db.audit(user, "apps.catalog_sync", f"{n} Programme")
    return redirect("/apps/outdated#settings", msg=f"Homebrew-Katalog: {n} Programme")


def _rematch(db: Database) -> None:
    """Lücken neu berechnen (geänderte Einstellung oder neuer Katalog)."""
    from . import vulns
    for h in db.query("SELECT id FROM hosts WHERE os_id IN ('windows', 'macos')"):
        vulns.match_host(db, db.get_host(h["id"]))


# --------------------------------------------------------------------------
# API
# --------------------------------------------------------------------------

@api.get("/apps/outdated")
def api_outdated(user: str = Depends(api_role("viewer")), db: Database = Depends(get_db)):
    """Veraltete Programme flottenweit, je Programm mit den betroffenen Rechnern (riskante zuerst)."""
    return appupdates.by_app(db)


@api.get("/hosts/{host_id}/apps/outdated")
def api_host_outdated(host_id: str, user: str = Depends(api_role("viewer")), db: Database = Depends(get_db)):
    """Veraltete Programme eines Rechners (installiert, verfügbar, Quelle winget/homebrew, riskant ja/nein)."""
    if not db.get_host(host_id):
        raise HTTPException(status_code=404, detail="Host nicht gefunden")
    return appupdates.outdated(db, host_id)


@api.get("/settings/appupdates")
def api_settings(user: str = Depends(api_role("admin")), db: Database = Depends(get_db)):
    """Einstellungen (an/aus, Homebrew-Abgleich, Abstände winget_hours/cask_hours in Stunden, was als Lücke zählt,
    Muster-Liste) und Stand des Katalogs."""
    return {**appupdates.config(db), **_status(db)}


@api.put("/settings/appupdates")
def api_settings_put(body: dict[str, Any] = Body(...), user: str = Depends(api_role("admin")),
                     db: Database = Depends(get_db)):
    """Teiländerung, z. B. {"scope": "all"}, {"winget_hours": 2, "cask_hours": 2} (1–24) oder
    {"risky_patterns": "chrome\\nfirefox"}."""
    try:
        cfg = appupdates.save_config(db, body, user)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    _rematch(db)
    return {**cfg, **_status(db)}


@api.post("/apps/catalog/sync")
def api_catalog_sync(user: str = Depends(api_role("admin")), db: Database = Depends(get_db)):
    """Homebrew-Katalog jetzt laden (sonst täglich, sobald es Macs gibt)."""
    try:
        n = appupdates.sync_casks(db)
    except (OSError, ValueError) as e:
        raise HTTPException(status_code=502, detail=f"Homebrew-Katalog nicht abrufbar: {e}")
    _rematch(db)
    db.audit(user, "apps.catalog_sync", f"{n} Programme")
    return {"ok": True, "count": n}


@api.post("/apps/outdated/update")
def api_update(body: dict[str, Any] = Body(...), user: str = Depends(api_role("operator")),
               db: Database = Depends(get_db)):
    """{"name": "Google Chrome"}: auf allen Windows-Rechnern mit diesem veralteten Programm per winget aktualisieren."""
    return {"jobs": _jobs(db, user, str(body.get("name") or ""), "app_update")}


@api.post("/apps/outdated/remind")
def api_remind(body: dict[str, Any] = Body(...), user: str = Depends(api_role("operator")),
               db: Database = Depends(get_db)):
    """{"name": "Google Chrome"}: die Benutzer aller Macs mit diesem veralteten Programm per Mitteilung erinnern."""
    return {"jobs": _jobs(db, user, str(body.get("name") or ""), "mac_notify")}
