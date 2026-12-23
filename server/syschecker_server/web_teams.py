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
    tlist, without = teams.overview(db)
    team = teams.get_team(db, edit) if edit and edit != "new" else None
    users = db.list_users()
    user_opts = [(u["username"], u["username"] + (f" · {u['email']}" if u["email"] else " · keine E-Mail hinterlegt")
                  + (" · deaktiviert" if u["disabled"] else "")) for u in users]
    return render(request, "teams.html", teams_=tlist, editing=bool(edit), team=team, without=without,
                  group_teams=[g for g in groups.list_groups(db) if g.get("team_id")], user_opts=user_opts,
                  team_users=[u for u in (team.get("member_users") or "").split(",") if u] if team else [],
                  team_emails=[e for e in (team["emails"] or "").split(",") if e] if team else [],
                  team_hooks=teams.webhooks(team) if team else [], WEBHOOK_TYPES=teams.WEBHOOK_TYPES,
                  users_without_email=[u["username"] for u in users if not u["email"]])


@router.post("/teams")
async def team_save(request: Request, user: str = Depends(web_role("admin")), db: Database = Depends(get_db)):
    form = await request.form()
    tid = int(form.get("id")) if str(form.get("id") or "").isdigit() else None
    try:
        data = teams.clean({"name": form.get("name"), "description": form.get("description"),
                            "contact": form.get("contact"),
                            "emails": form.getlist("emails"), "member_users": form.getlist("member_users"),
                            "webhook_type": form.getlist("webhook_type"), "webhook_url": form.getlist("webhook_url"),
                            "slack_webhook": form.get("slack_webhook")},
                           known_users={u["username"] for u in db.list_users()})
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
    teams.set_host_owner(db, host_id, t, contact, location, notes)
    db.audit(user, "host.owner", f"{host['hostname']}: Team {t['name'] if t else '–'}, {location.strip()[:100]}")
    return redirect(f"/hosts/{host_id}", msg="Gespeichert")


@router.post("/groups/{gid}/team")
def group_team(gid: int, team: str = Form(""), user: str = Depends(web_role("admin")), db: Database = Depends(get_db)):
    g = groups.get_group(db, gid)
    if not g:
        raise HTTPException(status_code=404)
    t = teams.get_team(db, team) if team else None
    teams.set_group_team(db, gid, t)
    db.audit(user, "group.team", f"{g['name']}: {t['name'] if t else '–'}")
    return redirect("/groups", msg=f"Gruppe „{g['name']}“: Team {t['name'] if t else 'entfernt'}")
