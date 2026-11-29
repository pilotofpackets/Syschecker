"""Web-Oberfläche: Paketkatalog (Bereitstellen → Paketkatalog)."""

from __future__ import annotations

from fastapi import APIRouter, Depends, Form, Request
from fastapi.responses import HTMLResponse

from . import pkgcatalog, windows
from .db import Database
from .deps import get_db, require_web_user, web_role
from .web import redirect, render
from .plural import count as pl_count

router = APIRouter(include_in_schema=False)


@router.get("/package-catalog", response_class=HTMLResponse)
def catalog_page(request: Request, q: str = "", user: str = Depends(require_web_user),
                 db: Database = Depends(get_db)):
    return render(request, "package_catalog.html", groups=pkgcatalog.grouped(db), q=q,
                  suggestions=pkgcatalog.suggestions(db, q) if q or not pkgcatalog.names(db) else [],
                  only=(db.get_setting("pkg_catalog_only") or "1") == "1", count=len(pkgcatalog.names(db)),
                  categories=sorted({e["category"] for e in pkgcatalog.entries(db)} | {"Allgemein"}),
                  win_programs=windows.programs(db), WIN_MANAGERS=windows.MANAGERS)


@router.post("/package-catalog")
async def catalog_save(request: Request, user: str = Depends(web_role("admin")), db: Database = Depends(get_db)):
    form = await request.form()
    try:
        entry = pkgcatalog.clean(form)
    except ValueError as e:
        return redirect("/package-catalog", err=str(e))
    pkgcatalog.save(db, entry)
    db.audit(user, "pkgcatalog.save", entry["name"])
    return redirect("/package-catalog", msg=f"{entry['name']} im Katalog")


@router.post("/package-catalog/import")
async def catalog_import(request: Request, user: str = Depends(web_role("admin")), db: Database = Depends(get_db)):
    form = await request.form()
    category = str(form.get("category") or "").strip() or pkgcatalog.CATEGORY_DEFAULT
    added = []
    for name in form.getlist("names"):
        try:
            pkgcatalog.save(db, pkgcatalog.clean({"name": name, "category": category}))
            added.append(name)
        except ValueError:
            continue
    db.audit(user, "pkgcatalog.import", ", ".join(added)[:500])
    back = str(form.get("back") or "")
    target = back if back.startswith("/hosts/") and "//" not in back else "/package-catalog"
    return redirect(target, msg=f"{pl_count(len(added), 'Paket|Pakete')} in den Katalog aufgenommen")


@router.post("/package-catalog/{name}/delete")
def catalog_delete(name: str, user: str = Depends(web_role("admin")), db: Database = Depends(get_db)):
    pkgcatalog.delete(db, name)
    db.audit(user, "pkgcatalog.delete", name)
    return redirect("/package-catalog", msg=f"{name} aus dem Katalog entfernt")


@router.post("/package-catalog/settings")
def catalog_settings(only: str = Form(""), user: str = Depends(web_role("admin")), db: Database = Depends(get_db)):
    db.set_setting("pkg_catalog_only", "1" if only else "0")
    db.audit(user, "pkgcatalog.settings", "nur Katalog" if only else "frei")
    return redirect("/package-catalog", msg="Gespeichert")
