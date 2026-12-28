"""Web-Oberfläche: Änderungsaufträge (NTP/DNS/Benutzer nachträglich) mit Protokoll."""

from __future__ import annotations

import json
import re

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import HTMLResponse, PlainTextResponse, RedirectResponse

from . import changes, groups, hostplan, i18n
from .db import Database
from .deps import get_db, require_web_user, web_role
from .permissions import allowed_hosts
from .web import render
from .plural import count as pl_count

router = APIRouter(include_in_schema=False)
TARGETS = {"hosts": "ausgewählte Hosts", "group": "Hosts einer Gruppe", "profile": "Hosts mit Profil",
           "all": "alle Hosts"}


@router.get("/changes", response_class=HTMLResponse)
def changes_page(request: Request, user: str = Depends(require_web_user), db: Database = Depends(get_db)):
    return render(request, "changes.html", items=changes.list_changes(db), describe=changes.describe)


def user_ops_from_form(form) -> list[dict]:
    idx = sorted({int(m.group(1)) for k in form.keys() if (m := re.match(r"^e(\d+)_name$", k))})
    ops = []
    for i in idx:
        name = (form.get(f"e{i}_name") or "").strip()
        if not name:
            continue
        removes = [line for val in form.getlist(f"e{i}_keys_remove") for line in val.splitlines() if line.strip()]
        ops.append({"name": name, "action": form.get(f"e{i}_action") or "edit",
                    "password": form.get(f"e{i}_password") or None, "lock_password": form.get(f"e{i}_lockpw") == "1",
                    "ssh_keys": form.get(f"e{i}_keys") or "", "keys_mode": form.get(f"e{i}_keys_mode") or "add",
                    "keys_remove": [v.strip() for v in removes], "groups": form.get(f"e{i}_groups") or "",
                    "groups_mode": form.get(f"e{i}_groups_mode") or "add", "sudo": form.get(f"e{i}_sudo") or None,
                    "shell": form.get(f"e{i}_shell") or "", "ssh_password": form.get(f"e{i}_sshpw") or None})
    return ops


def _form_ctx(db: Database, user: str, **kw) -> dict:
    return dict(hosts=allowed_hosts(db, user, db.list_hosts()), host_groups=groups.list_groups(db),
                profiles=db.list_profiles(), TARGETS=TARGETS, USER_ACTIONS=hostplan.USER_ACTIONS,
                SHELLS=hostplan.SHELLS, KEY_MODES=changes.KEY_MODES, GROUP_MODES=changes.GROUP_MODES, **kw)


@router.get("/changes/new", response_class=HTMLResponse)
def change_new(request: Request, host_id: str = "", user_name: str = "", op: str = "edit",
               user: str = Depends(web_role("operator")), db: Database = Depends(get_db)):
    """Vorbelegt aus der Host-Seite: ?host_id=…&user_name=anna&op=edit|lock|unlock|delete"""
    form: dict = {}
    user_ops: list[dict] = []
    if user_name:
        row = db.one("SELECT * FROM host_users WHERE host_id = ? AND name = ?", (host_id, user_name)) or {}
        groups_ = [g for g in (row.get("groups") or "").split(",") if g and g != user_name]
        user_ops = [{"name": user_name, "action": op if op in hostplan.USER_ACTIONS else "edit",
                     "groups": groups_, "groups_mode": "exact" if row else "add",
                     "existing_keys": json.loads(row.get("ssh_keys") or "[]") if row else [], "shell": "",
                     "sudo": ""}]
        if row:                                      # „unverändert“ zeigt den Stand, sonst liest es sich wie „aus“
            from .accountops import ssh_password_allowed
            user_ops[0].update(now_sudo=bool(row.get("admin")),
                               now_ssh=ssh_password_allowed(db, db.get_host(host_id) or {"id": host_id}, user_name))
        form = {"do_users": "1", "title": f"Benutzer {user_name}: {hostplan.USER_ACTIONS.get(op, op)}"}
    return render(request, "changes.html", items=changes.list_changes(db), describe=changes.describe, new=True,
                  **_form_ctx(db, user, selected=[host_id] if host_id else [], form=form, user_ops=user_ops or [{}]))


@router.post("/changes")
async def change_create(request: Request, user: str = Depends(web_role("operator")), db: Database = Depends(get_db)):
    from .api import select_hosts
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
                                 or None, role=str(form.get("role") or ""))
        hosts = allowed_hosts(db, user, hosts)
        if not hosts:
            raise ValueError("Keine Hosts ausgewählt")
        actions = changes.parse_actions(form, user_ops_from_form(form) if form.get("do_users") else [])
    except (ValueError, hostplan.PlanError) as e:
        return render(request, "changes.html", items=changes.list_changes(db), describe=changes.describe, new=True,
                      **_form_ctx(db, user, selected=form.getlist("host_ids"), form=form, error=str(e),
                                  user_ops=[dict(u, groups=[g.strip() for g in u["groups"].split(",") if g.strip()])
                                            for u in user_ops_from_form(form)] or [{}]))
    title = str(form.get("title") or "").strip()[:120] or ", ".join(
        changes.ACTIONS[k] for k in ("time", "dns", "users") if k in actions) + " ändern"
    cid = changes.start(db, title, str(form.get("note") or "").strip()[:2000], actions, hosts, user)
    db.audit(user, "change.start", f"#{cid} {title}: {pl_count(len(hosts), 'Host|Hosts')}")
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
    return PlainTextResponse(i18n.script(changes.report(c)), media_type="text/markdown; charset=utf-8",
                             headers={"Content-Disposition": f'attachment; filename="aenderung-{cid}.md"'})

