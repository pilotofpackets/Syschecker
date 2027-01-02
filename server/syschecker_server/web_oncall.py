"""Web-Oberfläche: Bereitschaft – Alarme bestätigen/erledigen, Bereitschaftsplan, Vertretungen, Eskalation."""

from __future__ import annotations


from fastapi import APIRouter, Depends, Form, HTTPException, Request
from fastapi.responses import HTMLResponse

from . import dates, oncall, usertz
from .db import Database, has_role
from .deps import get_db, require_web_user, web_role
from .web import current_user, redirect, render

router = APIRouter(include_in_schema=False)


def _ctx(request: Request, db: Database, show: str = "active") -> dict:
    from .notify import CLIENT_EVENTS
    cfg = oncall.config(db)
    me = current_user(request) or {}
    users = db.list_users()
    critical = [(k, v[0]) for k, v in _events().items() if _severity(k) == "critical"]
    return {"cfg": cfg, "who": oncall.who(db, cfg=cfg), "shifts": oncall.shifts(db, cfg=cfg),
            "overrides": oncall.overrides(db), "alerts": oncall.list_alerts(db, show if show in ("active", "resolved")
                                                                             else "active"),
            "show": show, "TARGETS": oncall.TARGETS, "PERIODS": oncall.PERIODS, "WEEKDAYS": oncall.WEEKDAYS,
            "STEP_COUNT": oncall.MAX_STEPS, "users_": [u for u in users if not u["disabled"]],
            "users_no_email": [u["username"] for u in users if not u["email"] and u["username"] in cfg["members"]],
            "critical_events": critical, "selected_kinds": cfg["kinds"] or [k for k, _ in critical],
            "client_events_": [(k, label) for k, label in critical if k in CLIENT_EVENTS], "selected_client_kinds": cfg["client_kinds"],
            "may_handle": oncall.may_handle(db, me.get("username", "")), "me": me.get("username", "")}


def _events() -> dict:
    from .notify import EVENTS
    return EVENTS


def _severity(kind: str) -> str:
    from .notify import SEVERITY
    return SEVERITY.get(kind, "info")


@router.get("/oncall", response_class=HTMLResponse)
def oncall_page(request: Request, edit: str = "", show: str = "active", user: str = Depends(require_web_user),
                db: Database = Depends(get_db)):
    ctx = _ctx(request, db, show)
    me = current_user(request) or {}
    if edit == "settings" and not has_role(me.get("role"), "admin"):
        edit = ""
    if edit == "override" and not ctx["may_handle"]:
        edit = ""
    return render(request, "oncall.html", edit=edit, **ctx)


def _form_settings(form) -> dict:
    members = [m.strip() for m in form.getlist("member") if m.strip()]
    ntfy = form.getlist("member_ntfy")
    contacts = {m: {"ntfy": (ntfy[i] if i < len(ntfy) else "").strip()} for i, m in enumerate(form.getlist("member"))
                if m.strip()}
    afters, tos = form.getlist("step_after"), form.getlist("step_to")
    steps = [{"after": afters[i] if i < len(afters) else 0, "to": to} for i, to in enumerate(tos) if to]
    return {"enabled": form.get("enabled") == "1", "members": members, "contacts": contacts,
            "period": form.get("period") or "week", "handover_day": form.get("handover_day") or 0,
            "handover_time": form.get("handover_time") or "", "anchor": form.get("anchor") or "", "steps": steps,
            "repeat": form.get("repeat") or 0, "kinds": form.getlist("kinds"),
            "client_kinds": form.getlist("client_kinds") if form.get("client_mode") == "own" else None}


@router.post("/oncall/settings", response_class=HTMLResponse)
async def oncall_settings(request: Request, user: str = Depends(web_role("admin")), db: Database = Depends(get_db)):
    form = await request.form()
    body = _form_settings(form)
    from .notify import SEVERITY
    critical = [k for k, s in SEVERITY.items() if s == "critical"]
    if sorted(body["kinds"]) == sorted(critical):
        body["kinds"] = []                                   # alle kritischen = Voreinstellung (auch künftige)
    try:
        oncall.save_config(db, body, user)
    except ValueError as e:
        # Eingaben bleiben stehen: Seite mit dem Formular und den eingegebenen Werten neu zeigen
        ctx = _ctx(request, db)
        draft = dict(ctx["cfg"], **{k: v for k, v in body.items() if k != "kinds"})
        draft["kinds"] = body["kinds"]
        ctx.update(cfg=draft, selected_kinds=body["kinds"], selected_client_kinds=body["client_kinds"], who=oncall.who(db), error=str(e))
        return render(request, "oncall.html", edit="settings", **ctx)
    return redirect("/oncall", msg="Bereitschaft gespeichert")


def _ts(value: str, request: Request) -> int:
    try:
        dt = dates.parse_moment(value)
    except ValueError:
        raise ValueError("Beginn und Ende als Datum mit Uhrzeit angeben")
    return int(dt.replace(tzinfo=usertz.of(request)).timestamp())


@router.post("/oncall/overrides", response_class=HTMLResponse)
def override_add(request: Request, username: str = Form(...), starts: str = Form(...), ends: str = Form(...),
                 note: str = Form(""), user: str = Depends(require_web_user), db: Database = Depends(get_db)):
    if not oncall.may_handle(db, user):
        raise HTTPException(status_code=403, detail="Vertretungen tragen Operatoren und Mitglieder des Plans ein")
    try:
        oncall.add_override(db, username, _ts(starts, request), _ts(ends, request), note.strip(), user)
    except ValueError as e:
        ctx = _ctx(request, db)
        ctx.update(error=str(e), draft_override={"username": username, "starts": starts, "ends": ends, "note": note})
        return render(request, "oncall.html", edit="override", **ctx)
    return redirect("/oncall", msg=f"Vertretung für {username} eingetragen")


@router.post("/oncall/overrides/{oid}/delete")
def override_delete(oid: int, user: str = Depends(require_web_user), db: Database = Depends(get_db)):
    row = db.one("SELECT * FROM oncall_overrides WHERE id = ?", (oid,))
    if not row:
        raise HTTPException(status_code=404)
    me = db.get_user(user) or {}
    if not (has_role(me.get("role"), "admin") or row["created_by"] == user or row["username"] == user):
        raise HTTPException(status_code=403, detail="Nur eigene Vertretungen (oder als Admin) löschen")
    oncall.delete_override(db, oid, user)
    return redirect("/oncall", msg="Vertretung gelöscht")


@router.get("/oncall/alerts/{aid}", response_class=HTMLResponse)
def alert_page(request: Request, aid: int, user: str = Depends(require_web_user), db: Database = Depends(get_db)):
    a = oncall.get_alert(db, aid)
    if not a:
        raise HTTPException(status_code=404)
    return render(request, "oncall_alert.html", alert=a, may_handle=oncall.may_handle(db, user),
                  TARGETS=oncall.TARGETS)


@router.post("/oncall/alerts/{aid}/ack")
def alert_ack(aid: int, back: str = Form(""), user: str = Depends(require_web_user), db: Database = Depends(get_db)):
    if not oncall.may_handle(db, user):
        raise HTTPException(status_code=403, detail="Bestätigen dürfen Operatoren und Mitglieder des Plans")
    target = back if back.startswith("/oncall") else f"/oncall/alerts/{aid}"
    try:
        oncall.ack(db, aid, user)
    except LookupError:
        raise HTTPException(status_code=404)
    except ValueError as e:
        return redirect(target, err=str(e))
    return redirect(target, msg="Alarm bestätigt – du kümmerst dich darum")


@router.post("/oncall/alerts/{aid}/resolve")
def alert_resolve(aid: int, note: str = Form(""), back: str = Form(""), user: str = Depends(require_web_user),
                  db: Database = Depends(get_db)):
    if not oncall.may_handle(db, user):
        raise HTTPException(status_code=403, detail="Erledigen dürfen Operatoren und Mitglieder des Plans")
    target = back if back.startswith("/oncall") else f"/oncall/alerts/{aid}"
    try:
        oncall.resolve(db, aid, user, note.strip())
    except LookupError:
        raise HTTPException(status_code=404)
    except ValueError as e:
        return redirect(target, err=str(e))
    return redirect(target, msg="Alarm erledigt")
