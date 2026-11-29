"""Web-Oberfläche: Hostgruppen."""

from __future__ import annotations

from fastapi import APIRouter, Depends, Form, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse

from . import groups, teams
from .db import Database
from .deps import get_db, require_web_user, web_role
from .web import redirect, render
from .plural import count as pl_count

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
    rules = group["rules"] if group else {}
    hosts = sorted(db.list_hosts(), key=lambda h: (h["hostname"] or "").lower())
    by_id = {h["id"]: h["hostname"] for h in hosts}

    def names(key):                                     # feste/ausgenommene Hosts: früher teils als ID gespeichert
        return [by_id.get(x, x) for x in rules.get(key) or []]

    categories = [r["name"] for r in db.query("SELECT name FROM categories ORDER BY sort_order, name")]
    tags = sorted({t.strip() for h in hosts for t in (h["tags"] or "").split(",") if t.strip()}, key=str.lower)
    sel = {k: list(rules.get(k) or []) for k in groups.RULE_KEYS}
    sel["hosts"], sel["exclude_hosts"] = names("hosts"), names("exclude_hosts")
    host_opts = [(h["hostname"], f"{h['hostname']} · {h['os_pretty'] or h['os_id'] or ''}".rstrip(" ·"))
                 for h in hosts]
    host_opts += [(x, f"{x} (nicht mehr vorhanden)") for x in sel["hosts"] + sel["exclude_hosts"]
                  if x not in {o[0] for o in host_opts}]
    return render(request, "groups.html", groups_=overview, group=group, editing=bool(edit), sel=sel,
                  categories=categories + [c for c in sel["categories"] if c not in categories],
                  profiles=sorted({p["name"] for p in db.list_profiles()} | set(sel["profiles"])),
                  tags=sorted(set(tags) | set(sel["tags"]) | set(sel["only_tags"]), key=str.lower),
                  os_opts=groups.os_choices(hosts, sel["os"]), host_opts=host_opts, LABELS=groups.LABELS,
                  all_teams=teams.list_teams(db))


def _rules_from(raw) -> dict:
    """Formular → Regeln: Mehrfachauswahl (Chips, Häkchenliste) plus die wenigen Freitextfelder."""
    form = dict(raw)
    for key in groups.RULE_KEYS:
        form[key] = raw.getlist(key) + raw.getlist(key + "_extra")
    return form


@router.post("/groups/preview")
async def group_preview(request: Request, user: str = Depends(web_role("admin")), db: Database = Depends(get_db)):
    """Live-Vorschau im Formular: welche Hosts würden die Regeln jetzt treffen?"""
    hosts = groups.preview(db, _rules_from(await request.form()))
    return JSONResponse({"count": len(hosts), "hosts": [h["hostname"] for h in hosts[:200]]})


@router.post("/groups")
async def group_save(request: Request, user: str = Depends(web_role("admin")), db: Database = Depends(get_db)):
    raw = await request.form()
    form = _rules_from(raw)
    gid = int(form.get("id") or 0) or None
    try:
        data = groups.clean(form)
    except ValueError as e:
        return redirect(f"/groups?edit={gid or 'new'}", err=str(e))
    other = groups.get_group(db, data["name"])
    if other and other["id"] != gid:
        return redirect(f"/groups?edit={gid or 'new'}", err="Name bereits vergeben")
    gid = groups.save(db, data, gid)
    if "team" in raw:
        teams.set_group_team(db, gid, teams.get_team(db, raw.get("team")) if raw.get("team") else None)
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
    changed = groups.assign_host(db, host, wanted)
    db.audit(user, "group.assign", f"{host['hostname']}: {', '.join(sorted(wanted)) or '–'}")
    return redirect(f"/hosts/{host_id}", msg="Gruppen gespeichert" if changed else "Keine Änderung")


@router.post("/groups/{gid}/delete")
def group_delete(gid: int, user: str = Depends(web_role("admin")), db: Database = Depends(get_db)):
    g = groups.get_group(db, gid)
    if not g:
        raise HTTPException(status_code=404)
    used = groups.used_by_schedule(db, g["name"])
    if used:
        return redirect("/groups", err=f"Gruppe wird im Zeitplan „{used}“ verwendet")
    groups.delete(db, gid)
    db.audit(user, "group.delete", g["name"])
    return redirect("/groups", msg=f"Gruppe „{g['name']}“ gelöscht")


@router.post("/groups/{gid}/maintenance")
def group_maintenance(gid: int, action: str = Form(...), duration: str = Form("2h"), reason: str = Form(""),
                      user: str = Depends(web_role("operator")), db: Database = Depends(get_db)):
    from . import maintenance
    g = groups.get_group(db, gid)
    if not g:
        raise HTTPException(status_code=404)
    try:
        hosts = maintenance.group_action(db, g, user, action, duration, reason)
    except ValueError as e:
        return redirect("/groups", err=str(e))
    db.audit(user, "group.maintenance" + ("_stop" if action == "stop" else ""),
             f"{g['name']}: {pl_count(len(hosts), 'Host|Hosts')} {reason.strip()[:200]}")
    return redirect("/groups", msg=f"Wartungsmodus {'beendet' if action == 'stop' else 'gestartet'} für "
                                   f"{pl_count(len(hosts), 'Host|Hosts')} in „{g['name']}“")
