"""Web-Oberfläche: Zeitpläne und Wartungsfenster."""

from __future__ import annotations

import json
import time

from fastapi import APIRouter, Depends, Form, HTTPException, Request
from fastapi.responses import HTMLResponse

from . import groups, scheduling
from .db import JOB_TYPES, Database, now
from .deps import get_db, get_settings, require_web_user, web_role
from .web import redirect, render

router = APIRouter(include_in_schema=False)


def _form_dict(form) -> dict:
    data = {k: form.get(k) for k in form.keys()}
    data["days"] = form.getlist("days")
    data["job_types"] = form.getlist("job_types")
    return data


@router.get("/schedules", response_class=HTMLResponse)
def schedules(request: Request, user: str = Depends(require_web_user), db: Database = Depends(get_db)):
    tz = scheduling.timezone(db)
    rows = db.query("SELECT * FROM schedules ORDER BY name")
    for s in rows:
        s["waves"] = json.loads(s.get("waves_json") or "[]")
        s["checks"] = json.loads(s.get("checks_json") or "null")
        nxt = scheduling.next_run(s, db)
        s["next"] = f"{scheduling.WEEKDAYS[nxt.weekday()]} {nxt:%d.%m. %H:%M}" if nxt else "–"
        s["when"] = f"{scheduling.days_label(s['days'])} {s['time']}"
    wins = db.query("SELECT * FROM maintenance_windows ORDER BY name")
    local = scheduling.datetime.fromtimestamp(time.time(), tz)
    for w in wins:
        w["when"] = f"{scheduling.days_label(w['days'])} {w['start']} für {w['duration'] / 60:g} h"
        w["open"] = bool(w["enabled"]) and scheduling.window_open(w, local)
        nxt = scheduling.window_next(w, local)
        w["next"] = f"{scheduling.WEEKDAYS[nxt.weekday()]} {nxt:%d.%m. %H:%M}" if nxt else "–"
    hosts = db.list_hosts()
    auto = {"on": [h for h in hosts if h.get("autoupdate_enabled") == 1],
            "off": [h for h in hosts if h.get("autoupdate_enabled") == 0],
            "unknown": [h for h in hosts if h.get("autoupdate_enabled") is None]}
    return render(request, "schedules.html", schedules=rows, windows=wins, profiles=db.list_profiles(),
                  locked=scheduling.updates_locked_globally(db), auto=auto,
                  host_locks=[h for h in hosts if h.get("update_lock")], SERVER_ACTIONS=scheduling.SERVER_ACTIONS,
                  targets=scheduling.TARGETS, weekdays=scheduling.WEEKDAYS, gateable=scheduling.GATEABLE,
                  tz=str(tz.key), now_local=f"{local:%d.%m.%Y %H:%M}", JOB_TYPES=JOB_TYPES,
                  host_groups=groups.list_groups(db))


@router.post("/schedules")
async def schedule_create(request: Request, user: str = Depends(web_role("operator")), db: Database = Depends(get_db)):
    try:
        s = scheduling.clean_schedule(_form_dict(await request.form()), db)
        from .permissions import user_groups
        mine = user_groups(db, user)
        # eingeschränkte Benutzer: Zeitpläne nur für eigene Gruppen (Zeitpläne laufen später ohne Benutzer)
        if mine and (s["target"] != "group" or s["group_name"] not in mine or
                     any(w["group"] not in mine for w in json.loads(s["waves_json"] or "[]"))):
            raise ValueError(f"Du darfst Zeitpläne nur für deine Gruppen anlegen ({', '.join(mine)}); "
                             "Hosts: „aus Gruppe“ wählen")
    except ValueError as e:
        return redirect("/schedules", err=str(e))
    db.execute("INSERT INTO schedules(name, job_type, params_json, target, profile, days, time, created_by, "
               "created_at, group_name, waves_json, checks_json) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
               (s["name"], s["job_type"], s["params_json"], s["target"], s["profile"], s["days"], s["time"], user,
                now(), s["group_name"], s["waves_json"], s["checks_json"]))
    db.audit(user, "schedule.create", f"{s['name']}: {s['job_type']} {s['days']} {s['time']}")
    return redirect("/schedules", msg=f"Zeitplan „{s['name']}“ angelegt")


@router.post("/schedules/{sid}/{action}")
def schedule_action(sid: int, action: str, request: Request, user: str = Depends(web_role("operator")),
                    db: Database = Depends(get_db), settings=Depends(get_settings)):
    s = db.one("SELECT * FROM schedules WHERE id = ?", (sid,))
    if not s:
        raise HTTPException(status_code=404)
    if action == "toggle":
        db.execute("UPDATE schedules SET enabled = 1 - enabled WHERE id = ?", (sid,))
        msg = "Zeitplan " + ("pausiert" if s["enabled"] else "aktiviert")
    elif action == "run":
        scheduling.run_schedule(db, s, settings, notifier=request.app.state.notifier, force=True)
        msg = f"„{s['name']}“ ausgeführt: " + db.one("SELECT last_result FROM schedules WHERE id = ?", (sid,))["last_result"]
    elif action == "delete":
        db.execute("DELETE FROM schedules WHERE id = ?", (sid,))
        msg = "Zeitplan gelöscht"
    else:
        raise HTTPException(status_code=404)
    db.audit(user, f"schedule.{action}", s["name"])
    return redirect("/schedules", msg=msg)


@router.post("/windows")
async def window_create(request: Request, user: str = Depends(web_role("operator")), db: Database = Depends(get_db)):
    try:
        w = scheduling.clean_window(_form_dict(await request.form()))
    except ValueError as e:
        return redirect("/schedules", err=str(e))
    db.execute("INSERT INTO maintenance_windows(name, profile, days, start, duration, job_types, created_by, "
               "created_at) VALUES(?, ?, ?, ?, ?, ?, ?, ?)",
               (w["name"], w["profile"], w["days"], w["start"], w["duration"], w["job_types"], user, now()))
    db.audit(user, "window.create", f"{w['name']}: {w['days']} {w['start']} {w['duration']} min")
    return redirect("/schedules", msg=f"Wartungsfenster „{w['name']}“ angelegt")


@router.post("/windows/{wid}/{action}")
def window_action(wid: int, action: str, user: str = Depends(web_role("operator")), db: Database = Depends(get_db)):
    w = db.one("SELECT * FROM maintenance_windows WHERE id = ?", (wid,))
    if not w:
        raise HTTPException(status_code=404)
    if action == "toggle":
        db.execute("UPDATE maintenance_windows SET enabled = 1 - enabled WHERE id = ?", (wid,))
        msg = "Wartungsfenster " + ("deaktiviert – zurückgehaltene Jobs laufen jetzt" if w["enabled"] else "aktiviert")
    elif action == "delete":
        db.execute("DELETE FROM maintenance_windows WHERE id = ?", (wid,))
        msg = "Wartungsfenster gelöscht"
    else:
        raise HTTPException(status_code=404)
    db.audit(user, f"window.{action}", w["name"])
    return redirect("/schedules", msg=msg)


@router.post("/schedules-timezone")
async def set_timezone(request: Request, user: str = Depends(web_role("admin")), db: Database = Depends(get_db)):
    name = str((await request.form()).get("timezone") or "").strip()
    try:
        scheduling.ZoneInfo(name)
    except (scheduling.ZoneInfoNotFoundError, ValueError):
        return redirect("/schedules", err=f"Unbekannte Zeitzone: {name}")
    db.set_setting("timezone", name)
    db.audit(user, "timezone", name)
    return redirect("/schedules", msg=f"Zeitzone: {name}")


@router.post("/updates/lock")
def updates_lock(lock: str = Form(""), user: str = Depends(web_role("admin")), db: Database = Depends(get_db)):
    db.set_setting("updates_locked", "1" if lock else "0")
    db.audit(user, "updates.lock" if lock else "updates.unlock", "global")
    return redirect("/schedules", msg="Automatische Updates gesperrt – Zeitpläne mit Paketänderungen werden übersprungen"
                    if lock else "Automatische Updates wieder erlaubt")


@router.post("/updates/os-autoupdate")
def os_autoupdate_all(enabled: str = Form(""), user: str = Depends(web_role("operator")),
                      db: Database = Depends(get_db)):
    want = 1 if enabled else 0
    from .permissions import allowed_hosts
    hosts = [h for h in allowed_hosts(db, user, db.list_hosts())
             if h.get("pkg_manager") in ("apt", "dnf") and h.get("autoupdate_enabled") != want]
    for h in hosts:
        db.create_job(h["id"], "autoupdate_set", {"enabled": bool(want)}, created_by=user, immediate=True)
    db.audit(user, "updates.os_autoupdate", f"{'an' if want else 'aus'} auf {len(hosts)} Host(s)")
    return redirect("/jobs", msg=f"Automatische OS-Updates werden auf {len(hosts)} Host(s) {'ein' if want else 'aus'}geschaltet")
