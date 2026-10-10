"""Web-Oberfläche: Hostgruppen."""

from __future__ import annotations

from fastapi import APIRouter, Depends, Form, HTTPException, Request
from fastapi.responses import HTMLResponse

from . import groups, teams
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
                  categories=categories, profiles=db.list_profiles(), tags=tags, LABELS=groups.LABELS,
                  all_hosts=sorted(db.list_hosts(), key=lambda h: (h["hostname"] or "").lower()),
                  all_teams=teams.list_teams(db))


@router.post("/groups")
async def group_save(request: Request, user: str = Depends(web_role("admin")), db: Database = Depends(get_db)):
    raw = await request.form()
    form = dict(raw)
    form["categories"] = raw.getlist("categories")      # Mehrfachauswahl
    form["profiles"] = raw.getlist("profiles")
    form["hosts"] = raw.getlist("hosts")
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


@router.post("/hosts/{host_id}/groups")
async def host_groups_assign(host_id: str, request: Request, user: str = Depends(web_role("admin")),
                             db: Database = Depends(get_db)):
    """Host direkt (als „fester Host“) Gruppen zuweisen bzw. daraus entfernen."""
    host = db.get_host(host_id)
    if not host:
        raise HTTPException(status_code=404)
    wanted = set((await request.form()).getlist("groups"))
    changed = []
    for g in groups.list_groups(db):
        fixed = list(g["rules"].get("hosts") or [])
        has = host["hostname"] in fixed or host_id in fixed
        if g["name"] in wanted and not has:
            fixed.append(host["hostname"])
        elif g["name"] not in wanted and has:
            fixed = [x for x in fixed if x not in (host["hostname"], host_id)]
        else:
            continue
        g["rules"]["hosts"] = fixed
        groups.save(db, {"name": g["name"], "description": g["description"], "rules": g["rules"]}, g["id"])
        changed.append(g["name"])
    db.audit(user, "group.assign", f"{host['hostname']}: {', '.join(sorted(wanted)) or '–'}")
    return redirect(f"/hosts/{host_id}", msg="Gruppen gespeichert" if changed else "Keine Änderung")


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


@router.post("/groups/{gid}/maintenance")
def group_maintenance(gid: int, action: str = Form(...), duration: str = Form("2h"), reason: str = Form(""),
                      user: str = Depends(web_role("operator")), db: Database = Depends(get_db)):
    from . import maintenance
    from .permissions import allowed_hosts
    g = groups.get_group(db, gid)
    if not g:
        raise HTTPException(status_code=404)
    hosts = allowed_hosts(db, user, groups.members(db, g))
    try:
        minutes = maintenance.parse_duration(duration)
        for h in hosts:
            if action == "stop":
                maintenance.stop(db, h["id"])
            else:
                maintenance.start(db, h["id"], minutes, reason, user)
    except ValueError as e:
        return redirect("/groups", err=str(e))
    db.audit(user, "group.maintenance" + ("_stop" if action == "stop" else ""),
             f"{g['name']}: {len(hosts)} Host(s) {reason.strip()[:200]}")
    return redirect("/groups", msg=f"Wartungsmodus {'beendet' if action == 'stop' else 'gestartet'} für "
                                   f"{len(hosts)} Host(s) in „{g['name']}“")
