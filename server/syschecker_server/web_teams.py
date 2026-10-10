"""Web-Oberfläche: Teams (Verantwortliche), Zuordnung an Hosts und Gruppen."""

from __future__ import annotations

from fastapi import APIRouter, Depends, Form, HTTPException, Request
from fastapi.responses import HTMLResponse

from . import groups, teams
from .db import Database
from .deps import get_db, require_web_user, web_role
from .permissions import require_host
from .web import redirect, render

router = APIRouter(include_in_schema=False)


@router.get("/teams", response_class=HTMLResponse)
def teams_page(request: Request, edit: str = "", user: str = Depends(require_web_user), db: Database = Depends(get_db)):
    tlist = teams.list_teams(db)
    tmap = teams.team_map(db)
    hosts = {h["id"]: h for h in db.list_hosts()}
    members: dict[int, list] = {}
    for hid, t in tmap.items():
        if hid in hosts:
            members.setdefault(t["id"], []).append(dict(hosts[hid], via=t["via"]))
    for t in tlist:
        t["members"] = sorted(members.get(t["id"], []), key=lambda h: h["hostname"].lower())
    without = sorted((h for h in hosts.values() if h["id"] not in tmap), key=lambda h: h["hostname"].lower())
    team = teams.get_team(db, edit) if edit and edit != "new" else None
    return render(request, "teams.html", teams_=tlist, editing=bool(edit), team=team, without=without,
                  group_teams=[g for g in groups.list_groups(db) if g.get("team_id")])


@router.post("/teams")
async def team_save(request: Request, user: str = Depends(web_role("admin")), db: Database = Depends(get_db)):
    form = await request.form()
    tid = int(form.get("id")) if str(form.get("id") or "").isdigit() else None
    try:
        data = teams.clean({k: form.get(k) for k in form.keys()})
        tid = teams.save(db, data, tid)
    except ValueError as e:
        return redirect(f"/teams?edit={tid or 'new'}", err=str(e))
    db.audit(user, "team.save", f"{data['name']}: {data['emails']}")
    return redirect("/teams", msg=f"Team „{data['name']}“ gespeichert")


@router.post("/teams/{tid}/delete")
def team_delete(tid: int, user: str = Depends(web_role("admin")), db: Database = Depends(get_db)):
    t = teams.get_team(db, tid)
    if not t:
        raise HTTPException(status_code=404)
    teams.delete(db, tid)
    db.audit(user, "team.delete", t["name"])
    return redirect("/teams", msg=f"Team „{t['name']}“ gelöscht")


@router.post("/hosts/{host_id}/owner")
def host_owner(host_id: str, team: str = Form(""), contact: str = Form(""), location: str = Form(""),
               notes: str = Form(""), user: str = Depends(web_role("operator")), db: Database = Depends(get_db)):
    host = db.get_host(host_id)
    if not host:
        raise HTTPException(status_code=404)
    require_host(db, user, host_id)
    t = teams.get_team(db, team) if team else None
    if team and not t:
        return redirect(f"/hosts/{host_id}", err="Team gibt es nicht")
    db.execute("UPDATE hosts SET team_id = ?, contact = ?, location = ?, notes = ? WHERE id = ?",
               (t["id"] if t else None, contact.strip()[:200], location.strip()[:200], notes.strip()[:2000], host_id))
    db.audit(user, "host.owner", f"{host['hostname']}: Team {t['name'] if t else '–'}, {location.strip()[:100]}")
    return redirect(f"/hosts/{host_id}", msg="Gespeichert")


@router.post("/groups/{gid}/team")
def group_team(gid: int, team: str = Form(""), user: str = Depends(web_role("admin")), db: Database = Depends(get_db)):
    g = groups.get_group(db, gid)
    if not g:
        raise HTTPException(status_code=404)
    t = teams.get_team(db, team) if team else None
    db.execute("UPDATE host_groups SET team_id = ? WHERE id = ?", (t["id"] if t else None, gid))
    db.audit(user, "group.team", f"{g['name']}: {t['name'] if t else '–'}")
    return redirect("/groups", msg=f"Gruppe „{g['name']}“: Team {t['name'] if t else 'entfernt'}")
