"""Web-Oberfläche: Teams (Verantwortliche), Zuordnung an Hosts und Gruppen."""

from __future__ import annotations

from fastapi import APIRouter, Depends, Form, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse

from . import groups, teamrules, teams, vms
from .db import Database
from .deps import get_db, require_web_user, web_role
from .permissions import allowed_ids, require_host
from .web import redirect, render

router = APIRouter(include_in_schema=False)


@router.get("/teams", response_class=HTMLResponse)
def teams_page(request: Request, edit: str = "", rule: str = "", user: str = Depends(require_web_user), db: Database = Depends(get_db)):
    tlist, without = teams.overview(db)
    team = teams.get_team(db, edit) if edit and edit != "new" else None
    users = db.list_users()
    user_opts = [(u["username"], u["username"] + (f" · {u['email']}" if u["email"] else " · keine E-Mail hinterlegt")
                  + (" · deaktiviert" if u["disabled"] else "")) for u in users]
    rules = teamrules.list_rules(db)
    count = {}
    for t in tlist:
        for h in t["members"]:
            count[(t["id"], h["via"])] = count.get((t["id"], h["via"]), 0) + 1
    for r in rules:
        r["used"] = count.get((r["team_id"], f"Regel {r['text']}"), 0)
    agentless = vms.without_agent(vms.list_vms(db)) if tlist and allowed_ids(db, user) is None else []
    return render(request, "teams.html", agentless=sorted(agentless, key=lambda v: (v["name"].lower(), v["vmid"])), rules_=rules, rule_open=rule == "new" or rule.isdigit(),
                  rule=next((r for r in rules if str(r["id"]) == rule), None), RULE_ROLES=teamrules.ROLES,
                  RULE_SYSTEMS=teamrules.SYSTEMS,
                  all_tags=sorted({t.strip() for h in db.query("SELECT tags FROM hosts") for t in (h["tags"] or "").split(",")
                                   if t.strip()}, key=str.lower) if rule else [],
                  teams_=tlist, editing=bool(edit), team=team, without=without,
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


@router.post("/teams/vms")
async def team_vms(request: Request, user: str = Depends(web_role("operator")), db: Database = Depends(get_db)):
    """Team je VM ohne Agent; nur Änderungen werden gespeichert. Benutzer mit Gruppen dürfen nur ihre Hosts zuordnen."""
    if allowed_ids(db, user) is not None:
        raise HTTPException(status_code=403, detail="Diese VM gehört zu keinem Host deiner Gruppen")
    form = await request.form()
    by_id = {str(t["id"]): t for t in db.query("SELECT id, name FROM teams")}
    changed = 0
    for v in vms.without_agent(vms.list_vms(db)):
        value = form.get(f"vm_{v['cluster_id']}_{v['vmid']}")
        if value is None or (value and value not in by_id) or value == str(v["team_id"] or ""):
            continue                                         # nicht im Formular, Team inzwischen gelöscht, unverändert
        teams.set_vm_team(db, v["cluster_id"], v["vmid"], by_id.get(value))
        db.audit(user, "vm.team", f"{v['cluster']}/{v['vmid']} {v['name']}: {by_id[value]['name'] if value else '–'}")
        changed += 1
    return redirect("/teams", msg=f"Gespeichert: {changed} geändert")


@router.post("/teams/{tid}/delete")
def team_delete(tid: int, user: str = Depends(web_role("admin")), db: Database = Depends(get_db)):
    t = teams.get_team(db, tid)
    if not t:
        raise HTTPException(status_code=404)
    teams.delete(db, tid)
    db.audit(user, "team.delete", t["name"])
    return redirect("/teams", msg=f"Team „{t['name']}“ gelöscht")


def _rule_form(form) -> dict:
    return {k: form.getlist(k) for k in teamrules.KEYS}


@router.post("/teams/rules/preview")
async def rule_preview(request: Request, user: str = Depends(web_role("admin")), db: Database = Depends(get_db)):
    """Live-Vorschau im Formular: welche Maschinen treffen die Merkmale?"""
    try:
        r = teamrules.clean(_rule_form(await request.form()))
    except ValueError as e:
        return JSONResponse({"error": str(e), "count": 0, "hosts": []})
    hosts = [h["hostname"] for h in db.list_hosts() if teamrules.matches(h, r)]
    return JSONResponse({"count": len(hosts), "hosts": hosts[:200]})


@router.post("/teams/rules")
async def rule_save(request: Request, user: str = Depends(web_role("admin")), db: Database = Depends(get_db)):
    form = await request.form()
    rid = int(form.get("id")) if str(form.get("id") or "").isdigit() else None
    try:
        t = teams.get_team(db, form.get("team"))
        if not t:
            raise ValueError("Team auswählen")
        if rid and not teamrules.get(db, rid):
            raise ValueError("Regel gibt es nicht mehr")
        r = teamrules.clean(_rule_form(form))
    except ValueError as e:
        return redirect(f"/teams?rule={rid or 'new'}", err=str(e))
    teamrules.save(db, t["id"], r, rid)
    db.audit(user, "team.rule", f"{teamrules.describe(r)} -> {t['name']}")
    return redirect("/teams#regeln", msg="Regel gespeichert")


@router.post("/teams/rules/{rid}/move")
def rule_move(rid: int, step: int = Form(...), user: str = Depends(web_role("admin")), db: Database = Depends(get_db)):
    teamrules.move(db, rid, -1 if step < 0 else 1)
    db.audit(user, "team.rule", f"Reihenfolge geändert (Regel {rid})")
    return redirect("/teams#regeln")


@router.post("/teams/rules/{rid}/delete")
def rule_delete(rid: int, user: str = Depends(web_role("admin")), db: Database = Depends(get_db)):
    r = teamrules.get(db, rid)
    if not r:
        raise HTTPException(status_code=404)
    teamrules.delete(db, rid)
    db.audit(user, "team.rule", f"gelöscht: {r['text']} -> {r['team']}")
    return redirect("/teams#regeln", msg="Regel gelöscht")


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
