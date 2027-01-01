"""Web-Oberfläche: Zeitpläne und Wartungsfenster."""

from __future__ import annotations

import json
import time

from fastapi import APIRouter, Depends, Form, HTTPException, Request
from fastapi.responses import HTMLResponse

from . import dates, groups, i18n, scheduling
from .db import JOB_TYPES, Database
from .deps import get_db, get_settings, require_web_user, web_role
from .permissions import require_schedule
from .web import redirect, render
from .plural import count as pl_count

router = APIRouter(include_in_schema=False)


def _form_dict(form) -> dict:
    data = {k: form.get(k) for k in form.keys()}
    data["days"] = form.getlist("days")
    data["job_types"] = form.getlist("job_types")
    data["pkg_pick"] = form.getlist("pkg_pick")      # Mehrfachauswahl (sonst würde ein Name in Buchstaben zerlegt)
    return data


# Häufige Aktionen für das geführte Anlegen: Schlüssel -> (Symbol, Bezeichnung, Erklärung, Job-Typ, Zusatzfelder)
ACTIONS = {
    "sec_updates": ("🛡️", "Sicherheitsupdates installieren", "Nur Updates, die Sicherheitslücken schließen – geringes Risiko.",
                    "upgrade", {"security_only": "1"}),
    "all_updates": ("🔄", "Alle Updates installieren", "Auch normale Fehlerbehebungen und neue Versionen.", "upgrade", {}),
    "reboot": ("⟳", "Neu starten", "Damit installierte Updates (z. B. am Systemkern) wirken.", "reboot", {}),
    "update_cache": ("📥", "Paketquellen aktualisieren", "Holt nur die Liste der verfügbaren Updates – installiert nichts.",
                     "update_cache", {}),
    "autoremove": ("🧹", "Aufräumen", "Entfernt nicht mehr benötigte Pakete und alte Kernel.", "autoremove", {}),
    "update_report": ("📨", "Update-Bericht senden", "Übersicht offener Updates per E-Mail/Chat – ändert nichts.",
                      "update_report", {}),
    "patch_report": ("📄", "Monatlicher Patch-Bericht", "PDF für den Vormonat, einmal im Monat.", "patch_report", {}),
    "backup_report": ("🗄️", "Monatlicher Sicherungsbericht", "PDF: Ist jede VM gesichert, geprüft, getestet?",
                      "backup_report", {}),
    "agent_update": ("⬆️", "Agent aktualisieren", "Hält den syschecker-Agent auf den Maschinen aktuell.", "agent_update", {}),
    "held_updates": ("⏳", "Zurückgestellte Updates installieren", "Von Ubuntu gestaffelte und zurückgehaltene Updates "
                     "(vollständiges Upgrade) – für Maschinen mit zurückgestellten Updates.", "full_upgrade",
                     {"include_phased": "1"}),
}
ICONS = {a[3]: a[0] for a in ACTIONS.values()} | {"full_upgrade": "🔄", "install": "📦", "remove": "🗑️", "refresh": "📡"}
DAY_NAMES = ["Montag", "Dienstag", "Mittwoch", "Donnerstag", "Freitag", "Samstag", "Sonntag"]


def day_text(days: str) -> str:
    """„Jeden Tag“, „Montag bis Freitag“, „Am Wochenende“, „Jeden Sonntag“ oder „Mo, Mi, Fr“."""
    d = scheduling.parse_days(days)
    if d == list(range(7)):
        return "Jeden Tag"
    if d == list(range(5)):
        return "Montag bis Freitag"
    if d == [5, 6]:
        return "Am Wochenende"
    if len(d) == 1:
        return f"Jeden {DAY_NAMES[d[0]]}"
    return ", ".join(scheduling.WEEKDAYS[i] for i in d)


def when_plain(days: str, time_: str) -> str:
    """„Jeden Tag um 03:00 Uhr“, „Montag bis Freitag um 07:00 Uhr“ …"""
    return f"{day_text(days)} um {time_} Uhr"


def target_plain(s: dict) -> str:
    t = s["target"]
    txt = {"all": "alle Maschinen", "security": "Maschinen mit offenen Sicherheitsupdates",
           "updates": "Maschinen mit offenen Updates", "reboot": "Maschinen, die einen Neustart brauchen",
           "held": "Maschinen mit zurückgestellten Updates", "agent_outdated": "Maschinen mit veraltetem Agent"}.get(t)
    if t == "profile":
        txt = f"Maschinen mit Profil „{s.get('profile')}“"
    elif t == "group":
        txt = f"Gruppe „{s.get('group_name')}“"
    role = {"server": " (nur Server)", "client": " (nur Clients)"}.get(s.get("role") or "", "")
    return (txt or scheduling.TARGETS.get(t, t)) + role


def week_view(schedules: list[dict], windows: list[dict]) -> list[dict]:
    """Wochenübersicht: je Tag die Wartungsfenster (Balken) und Zeitpläne (Punkte), Lage in Prozent des Tages."""
    days = [{"label": scheduling.WEEKDAYS[i], "windows": [], "runs": []} for i in range(7)]
    for w in windows:
        h, m = (int(x) for x in w["start"].split(":"))
        start = h * 60 + m
        for d in scheduling.parse_days(w["days"]):
            rest, day, begin = w["duration"], d, start
            while rest > 0:                                  # über Mitternacht: am nächsten Tag weiterzeichnen
                part = min(rest, 1440 - begin)
                days[day]["windows"].append({"left": begin / 14.4, "width": part / 14.4, "name": w["name"],
                                             "on": bool(w["enabled"]), "open": w.get("open")})
                rest, day, begin = rest - part, (day + 1) % 7, 0
    for s in schedules:
        h, m = (int(x) for x in s["time"].split(":"))
        for d in scheduling.parse_days(s["days"]):
            days[d]["runs"].append({"left": (h * 60 + m) / 14.4, "name": s["name"], "time": s["time"],
                                    "icon": ICONS.get(s["job_type"], "⚙️"), "on": bool(s["enabled"])})
    return days


NEW_SCHEDULE = {"id": None, "action": "sec_updates", "job_type": "full_upgrade", "time": "03:00", "days": [0, 1, 2, 3, 4, 5, 6],
                "target": "security", "group_name": "", "profile": "", "role": "", "name": "", "packages": "",
                "pkg_pick": [], "delay_minutes": 1, "always": False, "waves": "", "verify_auto": True, "checks": "",
                "verify_wait": 180, "advanced": False}
NEW_WINDOW = {"id": None, "start": "04:00", "hours": 2, "days": [6], "job_types": ["reboot", "upgrade", "full_upgrade"],
              "profile": "", "name": ""}


def _checks_text(c: dict | None) -> str:
    c = c or {}
    return "\n".join([f"service {x}" for x in c.get("services") or []] + [f"port {x}" for x in c.get("ports") or []]
                     + [f"url {x}" for x in c.get("urls") or []])


def schedule_values(row: dict) -> dict:
    """Gespeicherter Zeitplan -> Werte für das Formular (Bearbeiten im selben Panel wie beim Anlegen)."""
    from .rollouts import format_waves
    params = json.loads(row.get("params_json") or "{}")
    action = next((k for k, a in ACTIONS.items() if a[3] == row["job_type"]
                   and bool(params.get("security_only")) == bool(a[4].get("security_only"))
                   and bool(params.get("include_phased")) == bool(a[4].get("include_phased"))), "other")
    checks = json.loads(row.get("checks_json") or "null")
    waves = json.loads(row.get("waves_json") or "[]")
    pk = params.get("packages") or []
    pk = pk if isinstance(pk, list) else str(pk).split()
    v = dict(NEW_SCHEDULE, id=row["id"], action=action, job_type=row["job_type"], time=row["time"],
             days=scheduling.parse_days(row["days"]), target=row["target"], group_name=row.get("group_name") or "",
             profile=row.get("profile") or "", role=row.get("role") or "", name=row["name"],
             packages=" ".join(pk) if row["job_type"] == "remove" else "", pkg_pick=pk if row["job_type"] == "install" else [],
             delay_minutes=params.get("delay_minutes", 1), always=bool(params.get("always")),
             waves=format_waves(waves), verify_auto=bool((checks or {}).get("auto_services", True)),
             checks=_checks_text(checks), verify_wait=(checks or {}).get("wait_seconds", 180))
    v["advanced"] = bool(action == "other" or waves or row["job_type"] in ("install", "remove"))
    return v


def window_values(row: dict) -> dict:
    return {"id": row["id"], "start": row["start"], "hours": round(row["duration"] / 60, 2) if row["duration"] % 60
            else row["duration"] // 60, "days": scheduling.parse_days(row["days"]),
            "job_types": (row.get("job_types") or "").split(","), "profile": row.get("profile") or "", "name": row["name"]}


@router.get("/schedules", response_class=HTMLResponse)
def schedules(request: Request, edit: str = "", window: str = "", user: str = Depends(require_web_user),
              db: Database = Depends(get_db)):
    tz = scheduling.timezone(db)
    rows = db.query("SELECT * FROM schedules ORDER BY name")
    for s in rows:
        s["waves"] = json.loads(s.get("waves_json") or "[]")
        s["checks"] = json.loads(s.get("checks_json") or "null")
        nxt = scheduling.next_run(s, db)
        s["next"] = f"{i18n.t(scheduling.WEEKDAYS[nxt.weekday()])} {dates.moment(nxt)}" if nxt else "–"
        s["when"] = f"{scheduling.days_label(s['days'])} {s['time']}"
        s["when_plain"] = when_plain(s["days"], s["time"])
        s["target_plain"] = target_plain(s)
        s["icon"] = ICONS.get(s["job_type"], "⚙️")
        params = json.loads(s.get("params_json") or "{}")
        s["action_plain"] = ("Sicherheitsupdates installieren" if s["job_type"] == "upgrade" and params.get("security_only")
                             else scheduling.SERVER_ACTIONS.get(s["job_type"]) or JOB_TYPES.get(s["job_type"], s["job_type"]))
    wins = db.query("SELECT * FROM maintenance_windows ORDER BY name")
    local = scheduling.datetime.fromtimestamp(time.time(), tz)
    for w in wins:
        w["when"] = f"{scheduling.days_label(w['days'])} {w['start']} für {w['duration'] / 60:g} h"
        w["open"] = bool(w["enabled"]) and scheduling.window_open(w, local)
        nxt = scheduling.window_next(w, local)
        w["next"] = f"{i18n.t(scheduling.WEEKDAYS[nxt.weekday()])} {dates.moment(nxt)}" if nxt else "–"
        end = (int(w["start"][:2]) * 60 + int(w["start"][3:]) + w["duration"]) % 1440
        w["when_plain"] = f"{day_text(w['days'])} von {w['start']} bis {end // 60:02d}:{end % 60:02d} Uhr"
    hosts = db.list_hosts()
    auto = scheduling.autoupdate_overview(hosts)
    return render(request, "schedules.html", schedules=rows, windows=wins, profiles=db.list_profiles(),
                  locked=scheduling.updates_locked_globally(db), auto=auto,
                  host_locks=[h for h in hosts if h.get("update_lock")], SERVER_ACTIONS=scheduling.SERVER_ACTIONS,
                  targets=scheduling.TARGETS, weekdays=scheduling.WEEKDAYS, gateable=scheduling.GATEABLE,
                  tz=str(tz.key), now_local=dates.moment(local), JOB_TYPES=JOB_TYPES,
                  host_groups=groups.list_groups(db), ACTIONS=ACTIONS, week=week_view(rows, wins),
                  now_pos=(local.hour * 60 + local.minute) / 14.4, today=local.weekday(),
                  existing={s["name"] for s in rows}, new_sched=NEW_SCHEDULE, new_win=NEW_WINDOW,
                  edit_sched=next((schedule_values(s) for s in rows if str(s["id"]) == edit), None),
                  edit_win=next((window_values(w) for w in wins if str(w["id"]) == window), None))


@router.post("/schedules")
async def schedule_create(request: Request, user: str = Depends(web_role("operator")), db: Database = Depends(get_db)):
    data = _form_dict(await request.form())
    action = ACTIONS.get(data.get("action") or "")
    if action:                                   # geführtes Anlegen: Aktion bestimmt Job-Typ und Optionen
        data["job_type"] = action[3]
        data.pop("security_only", None)
        data.update(action[4])
    if not (data.get("name") or "").strip():
        try:
            label = action[1] if action else (scheduling.SERVER_ACTIONS.get(data.get("job_type") or "")
                                              or JOB_TYPES.get(data.get("job_type") or "", "Zeitplan"))
            data["name"] = f"{label} – {scheduling.days_label(data.get('days') or [])} {data.get('time') or ''}".strip()
        except ValueError:
            data["name"] = "Zeitplan"
    sid = int(data.get("id") or 0) or None
    old = db.one("SELECT * FROM schedules WHERE id = ?", (sid,)) if sid else None
    if sid and not old:
        raise HTTPException(status_code=404)
    if old:
        require_schedule(db, user, old)
    back = f"/schedules?edit={sid}" if sid else "/schedules#dlg-sched"
    try:
        s = scheduling.clean_schedule(data, db)
        scheduling.check_schedule_scope(db, user, s)
    except ValueError as e:
        return redirect(back, err=str(e))
    scheduling.save_schedule(db, s, user, sid)
    db.audit(user, "schedule.update" if sid else "schedule.create", f"{s['name']}: {s['job_type']} {s['days']} {s['time']}")
    return redirect("/schedules#zeitplaene", msg=f"Zeitplan „{s['name']}“ gespeichert" if sid else f"Zeitplan „{s['name']}“ angelegt")


@router.post("/schedules/{sid}/{action}")
def schedule_action(sid: int, action: str, request: Request, user: str = Depends(web_role("operator")),
                    db: Database = Depends(get_db), settings=Depends(get_settings)):
    s = db.one("SELECT * FROM schedules WHERE id = ?", (sid,))
    if not s:
        raise HTTPException(status_code=404)
    require_schedule(db, user, s)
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
    data = _form_dict(await request.form())
    if not (data.get("name") or "").strip():
        try:
            data["name"] = f"Wartung {scheduling.days_label(data.get('days') or [])} {data.get('start') or ''}".strip()
        except ValueError:
            data["name"] = "Wartungsfenster"
    wid = int(data.get("id") or 0) or None
    if wid and not db.one("SELECT id FROM maintenance_windows WHERE id = ?", (wid,)):
        raise HTTPException(status_code=404)
    try:
        w = scheduling.clean_window(data)
    except ValueError as e:
        return redirect(f"/schedules?window={wid}" if wid else "/schedules#dlg-win", err=str(e))
    scheduling.save_window(db, w, user, wid)
    db.audit(user, "window.update" if wid else "window.create", f"{w['name']}: {w['days']} {w['start']} {w['duration']} min")
    return redirect("/schedules#fenster", msg=f"Wartungsfenster „{w['name']}“ gespeichert" if wid
                    else f"Wartungsfenster „{w['name']}“ angelegt")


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
    try:
        name = scheduling.set_timezone(db, str((await request.form()).get("timezone") or ""))
    except ValueError as e:
        return redirect("/schedules", err=str(e))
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
    hosts = scheduling.set_os_autoupdate(db, user, bool(want))
    db.audit(user, "updates.os_autoupdate", f"{'an' if want else 'aus'} auf {pl_count(len(hosts), 'Host|Hosts')}")
    return redirect("/jobs", msg=f"Automatische OS-Updates werden auf {pl_count(len(hosts), 'Host|Hosts')} {'ein' if want else 'aus'}geschaltet")
