"""Web-Oberfläche: Hostgruppen."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import HTMLResponse

from . import groups
from .db import Database
from .deps import get_db, require_web_user, web_role
from .web import redirect, render

router = APIRouter(include_in_schema=False)


@router.get("/groups", response_class=HTMLResponse)
def groups_page(request: Request, edit: str = "", user: str = Depends(require_web_user),
                db: Database = Depends(get_db)):
    overview = groups.overview(db)
    group = None
    if edit and edit != "new":
        group = groups.get_group(db, edit)
        if not group:
            raise HTTPException(status_code=404)
    categories = [r["name"] for r in db.query("SELECT name FROM categories ORDER BY sort_order, name")]
    tags = sorted({t.strip() for h in db.list_hosts() for t in (h["tags"] or "").split(",") if t.strip()})
    return render(request, "groups.html", groups_=overview, group=group, editing=bool(edit),
                  categories=categories, profiles=db.list_profiles(), tags=tags, LABELS=groups.LABELS)


@router.post("/groups")
async def group_save(request: Request, user: str = Depends(web_role("admin")), db: Database = Depends(get_db)):
    raw = await request.form()
    form = dict(raw)
    form["categories"] = raw.getlist("categories")      # Mehrfachauswahl
    form["profiles"] = raw.getlist("profiles")
    gid = int(form.get("id") or 0) or None
    try:
        data = groups.clean(form)
    except ValueError as e:
        return redirect(f"/groups?edit={gid or 'new'}", err=str(e))
    other = groups.get_group(db, data["name"])
    if other and other["id"] != gid:
        return redirect(f"/groups?edit={gid or 'new'}", err="Name bereits vergeben")
    groups.save(db, data, gid)
    db.audit(user, "group.save", data["name"])
    return redirect("/groups", msg=f"Gruppe „{data['name']}“ gespeichert")


@router.post("/groups/{gid}/delete")
def group_delete(gid: int, user: str = Depends(web_role("admin")), db: Database = Depends(get_db)):
    g = groups.get_group(db, gid)
    if not g:
        raise HTTPException(status_code=404)
    used = db.one("SELECT name FROM schedules WHERE group_name = ? LIMIT 1", (g["name"],))
    if used:
        return redirect("/groups", err=f"Gruppe wird im Zeitplan „{used['name']}“ verwendet")
    groups.delete(db, gid)
    db.audit(user, "group.delete", g["name"])
    return redirect("/groups", msg=f"Gruppe „{g['name']}“ gelöscht")
