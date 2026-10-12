"""Web-Oberfläche: Änderungsaufträge (NTP/DNS/Benutzer nachträglich) mit Protokoll."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import HTMLResponse, PlainTextResponse, RedirectResponse

from . import changes, groups, hostplan
from .db import Database
from .deps import get_db, require_web_user, web_role
from .permissions import allowed_hosts
from .web import render

router = APIRouter(include_in_schema=False)
TARGETS = {"hosts": "ausgewählte Hosts", "group": "Hosts einer Gruppe", "profile": "Hosts mit Profil",
           "all": "alle Hosts"}


@router.get("/changes", response_class=HTMLResponse)
def changes_page(request: Request, user: str = Depends(require_web_user), db: Database = Depends(get_db)):
    return render(request, "changes.html", items=changes.list_changes(db), describe=changes.describe)


@router.get("/changes/new", response_class=HTMLResponse)
def change_new(request: Request, host_id: str = "", user: str = Depends(web_role("operator")),
               db: Database = Depends(get_db)):
    return render(request, "change_form.html", hosts=allowed_hosts(db, user, db.list_hosts()), selected=[host_id],
                  host_groups=groups.list_groups(db), profiles=db.list_profiles(), TARGETS=TARGETS, form={})


@router.post("/changes")
async def change_create(request: Request, user: str = Depends(web_role("operator")), db: Database = Depends(get_db)):
    from .api import select_hosts
    from .web_plans import users_from_form
    form = await request.form()
    target = form.get("target") or "hosts"
    try:
        if target not in TARGETS:
            raise ValueError("Unbekannte Auswahl")
        if target == "hosts":
            ids = set(form.getlist("host_ids"))
            hosts = [h for h in db.list_hosts() if h["id"] in ids]
        else:
            hosts = select_hosts(db, target, (form.get("group_name") if target == "group" else form.get("profile"))
                                 or None)
        hosts = allowed_hosts(db, user, hosts)
        if not hosts:
            raise ValueError("Keine Hosts ausgewählt")
        actions = changes.parse_actions(form, users_from_form(form) if form.get("do_users") else [])
    except (ValueError, hostplan.PlanError) as e:
        return render(request, "change_form.html", hosts=allowed_hosts(db, user, db.list_hosts()),
                      selected=form.getlist("host_ids"), host_groups=groups.list_groups(db),
                      profiles=db.list_profiles(), TARGETS=TARGETS, form=form, error=str(e))
    title = str(form.get("title") or "").strip()[:120] or ", ".join(
        changes.ACTIONS[k] for k in ("time", "dns", "users") if k in actions) + " ändern"
    cid = changes.start(db, title, str(form.get("note") or "").strip()[:2000], actions, hosts, user)
    db.audit(user, "change.start", f"#{cid} {title}: {len(hosts)} Host(s)")
    return RedirectResponse(f"/changes/{cid}", status_code=303)


@router.get("/changes/{cid}", response_class=HTMLResponse)
def change_page(request: Request, cid: int, user: str = Depends(require_web_user), db: Database = Depends(get_db)):
    c = changes.get(db, cid)
    if not c:
        raise HTTPException(status_code=404)
    return render(request, "change.html", c=c, report=changes.report(c), describe=changes.describe,
                  ACTIONS=changes.ACTIONS, JOB_STATES=changes.JOB_STATES)


@router.get("/changes/{cid}/protokoll.md")
def change_report(cid: int, user: str = Depends(require_web_user), db: Database = Depends(get_db)):
    c = changes.get(db, cid)
    if not c:
        raise HTTPException(status_code=404)
    return PlainTextResponse(changes.report(c), media_type="text/markdown; charset=utf-8",
                             headers={"Content-Disposition": f'attachment; filename="aenderung-{cid}.md"'})

