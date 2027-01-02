"""REST-API für Zeitpläne, Wartungsfenster, Update-Sperre, Rollouts, Hostgruppen und Teams.

Alles, was die Weboberfläche unter /schedules, /rollouts, /groups und /teams kann, geht hier per JSON.
Rollen wie in der Weboberfläche: Lesen ab viewer, Zeitpläne/Wartungsfenster/Rollouts/Wartungsmodus ab operator,
Gruppen, Teams, Zeitzone und globale Update-Sperre admin. Host-bezogene Aktionen beachten die Gruppen-Rechte.
"""

from __future__ import annotations

import json
import time
from datetime import datetime

from fastapi import APIRouter, Body, Depends, HTTPException, Request
from pydantic import BaseModel, Field

from . import groups, maintenance, rollouts, scheduling, teamrules, teams, usertz
from .db import Database, has_role
from .deps import api_role, api_user, get_db, get_settings
from .permissions import require_host, require_rollout, require_schedule
from .plural import count as pl_count

router = APIRouter(prefix="/api/v1")
viewer = Depends(api_role("viewer"))


def _bad(e: Exception):
    raise HTTPException(status_code=400, detail=str(e))


def _not_found(what: str):
    raise HTTPException(status_code=404, detail=f"{what} nicht gefunden")


def _iso(dt: datetime | None) -> str | None:
    return dt.isoformat() if dt else None


def _days(days: str) -> list[int]:
    return [int(d) for d in (days or "").split(",") if d != ""]


class Wave(BaseModel):
    group: str                  # Gruppenname oder * (alle übrigen)
    delay_hours: float = 0      # Wartezeit nach der vorigen Welle
    batch: int = 0              # gleichzeitig, 0 = alle


class JobFields(BaseModel):
    """Gemeinsame Felder für Zeitpläne und Rollouts (wie im Formular)."""
    job_type: str
    target: str = "all"         # all | security | updates | reboot | profile | agent_outdated | group
    role: str = ""              # zusätzlich nur server oder client (leer = beide)
    profile: str = ""
    group_name: str = ""
    packages: str | list[str] = ""
    security_only: bool = False
    delay_minutes: int | None = None
    # Wellen als Text („Gruppe | Wartezeit h | gleichzeitig“ je Zeile) oder Liste
    waves: str | list[Wave] = ""
    # Funktionsprüfung nach dem Job (nur mit Wellen): Zeilen „service X“, „port N“, „url …“
    checks: str | list[str] = ""
    verify_auto: bool = False   # vorher laufende Dienste automatisch prüfen
    verify_wait: int | None = None

    def form(self) -> dict:
        waves = self.waves if isinstance(self.waves, str) else \
            rollouts.format_waves([w.model_dump() for w in self.waves])
        return {"job_type": self.job_type, "target": self.target, "role": self.role, "profile": self.profile,
                "group_name": self.group_name,
                "packages": " ".join(self.packages) if isinstance(self.packages, list) else self.packages,
                "security_only": self.security_only,
                "delay_minutes": "" if self.delay_minutes is None else str(self.delay_minutes),
                "waves": waves, "checks": self.checks if isinstance(self.checks, str) else "\n".join(self.checks),
                "verify_auto": self.verify_auto, "verify_wait": "" if self.verify_wait is None else self.verify_wait}


# --------------------------------------------------------------------------
# Zeitzone, Update-Sperre, automatische OS-Updates
# --------------------------------------------------------------------------

@router.get("/schedules/timezone", tags=["schedules"], dependencies=[viewer])
def timezone_get(db: Database = Depends(get_db)):
    tz = scheduling.timezone(db)
    return {"timezone": str(tz.key), "now_local": datetime.fromtimestamp(time.time(), tz).isoformat()}


class TimezoneRequest(BaseModel):
    timezone: str


@router.put("/schedules/timezone", tags=["schedules"])
def timezone_set(req: TimezoneRequest, user: str = Depends(api_role("admin")), db: Database = Depends(get_db)):
    try:
        name = scheduling.set_timezone(db, req.timezone)
    except ValueError as e:
        _bad(e)
    db.audit(user, "timezone", name)
    return timezone_get(db)


@router.get("/updates/lock", tags=["schedules"], dependencies=[viewer])
def updates_lock_get(db: Database = Depends(get_db)):
    """Globale Sperre für zeitgesteuerte Paketänderungen und die einzeln gesperrten Hosts."""
    return {"locked": scheduling.updates_locked_globally(db),
            "host_locks": [{"id": h["id"], "hostname": h["hostname"], "reason": h.get("update_lock_reason") or ""}
                           for h in db.list_hosts() if h.get("update_lock")]}


class LockRequest(BaseModel):
    locked: bool


@router.put("/updates/lock", tags=["schedules"])
def updates_lock_set(req: LockRequest, user: str = Depends(api_role("admin")), db: Database = Depends(get_db)):
    db.set_setting("updates_locked", "1" if req.locked else "0")
    db.audit(user, "updates.lock" if req.locked else "updates.unlock", "global")
    return updates_lock_get(db)


def _host_refs(hosts: list[dict]) -> list[dict]:
    return [{"id": h["id"], "hostname": h["hostname"]} for h in hosts]


@router.get("/updates/os-autoupdate", tags=["schedules"], dependencies=[viewer])
def os_autoupdate_get(db: Database = Depends(get_db)):
    """Hosts nach Zustand der automatischen OS-Updates (an / aus / unbekannt)."""
    return {k: _host_refs(v) for k, v in scheduling.autoupdate_overview(db.list_hosts()).items()}


class AutoupdateRequest(BaseModel):
    enabled: bool


@router.post("/updates/os-autoupdate", tags=["schedules"])
def os_autoupdate_set(req: AutoupdateRequest, user: str = Depends(api_role("operator")),
                      db: Database = Depends(get_db)):
    """Automatische OS-Updates auf allen (erlaubten) apt/dnf-Hosts ein-/ausschalten (legt Jobs an)."""
    hosts = scheduling.set_os_autoupdate(db, user, req.enabled)
    db.audit(user, "updates.os_autoupdate", f"{'an' if req.enabled else 'aus'} auf {pl_count(len(hosts), 'Host|Hosts')}")
    return {"enabled": req.enabled, "hosts": _host_refs(hosts)}


# --------------------------------------------------------------------------
# Zeitpläne
# --------------------------------------------------------------------------

def _schedule_out(db: Database, s: dict) -> dict:
    nxt = scheduling.next_run(s, db)
    return {"id": s["id"], "name": s["name"], "enabled": bool(s["enabled"]), "job_type": s["job_type"],
            "params": json.loads(s["params_json"] or "{}"), "target": s["target"], "role": s.get("role") or "",
            "profile": s["profile"],
            "group_name": s.get("group_name") or "", "days": _days(s["days"]), "time": s["time"],
            "when": f"{scheduling.days_label(s['days'])} {s['time']}",
            "waves": json.loads(s.get("waves_json") or "[]"), "checks": json.loads(s.get("checks_json") or "null"),
            "next_run": _iso(nxt), "last_run": s["last_run"], "last_result": s["last_result"],
            "created_by": s["created_by"], "created_at": s["created_at"]}


def _schedule_or_404(db: Database, sid: int) -> dict:
    s = db.one("SELECT * FROM schedules WHERE id = ?", (sid,))
    if not s:
        _not_found("Zeitplan")
    return s


class ScheduleRequest(JobFields):
    name: str
    days: list[int] | str = []          # Wochentage 0=Mo … 6=So
    time: str = ""                      # HH:MM in der eingestellten Zeitzone
    always: bool = False                # update_report: auch senden, wenn alles aktuell ist
    autoupdate: bool = False            # autoupdate_set: einschalten (sonst ausschalten)

    def form(self) -> dict:
        return {**super().form(), "name": self.name, "days": self.days, "time": self.time, "always": self.always,
                "enabled": "1" if self.autoupdate else ""}


def _clean_schedule(db: Database, user: str, req: ScheduleRequest) -> dict:
    try:
        s = scheduling.clean_schedule(req.form(), db)
        scheduling.check_schedule_scope(db, user, s)
    except ValueError as e:
        _bad(e)
    return s


@router.get("/schedules", tags=["schedules"], dependencies=[viewer])
def schedules_list(db: Database = Depends(get_db)):
    return [_schedule_out(db, s) for s in db.query("SELECT * FROM schedules ORDER BY name")]


@router.post("/schedules", tags=["schedules"])
def schedule_create(req: ScheduleRequest, user: str = Depends(api_role("operator")), db: Database = Depends(get_db)):
    s = _clean_schedule(db, user, req)
    sid = scheduling.save_schedule(db, s, user)
    db.audit(user, "schedule.create", f"{s['name']}: {s['job_type']} {s['days']} {s['time']}")
    return _schedule_out(db, _schedule_or_404(db, sid))


@router.get("/schedules/{sid}", tags=["schedules"], dependencies=[viewer])
def schedule_get(sid: int, db: Database = Depends(get_db)):
    return _schedule_out(db, _schedule_or_404(db, sid))


@router.put("/schedules/{sid}", tags=["schedules"])
def schedule_update(sid: int, req: ScheduleRequest, user: str = Depends(api_role("operator")),
                    db: Database = Depends(get_db)):
    require_schedule(db, user, _schedule_or_404(db, sid))
    s = _clean_schedule(db, user, req)
    scheduling.save_schedule(db, s, user, sid)
    db.audit(user, "schedule.update", f"{s['name']}: {s['job_type']} {s['days']} {s['time']}")
    return _schedule_out(db, _schedule_or_404(db, sid))


@router.delete("/schedules/{sid}", tags=["schedules"])
def schedule_delete(sid: int, user: str = Depends(api_role("operator")), db: Database = Depends(get_db)):
    s = _schedule_or_404(db, sid)
    require_schedule(db, user, s)
    db.execute("DELETE FROM schedules WHERE id = ?", (sid,))
    db.audit(user, "schedule.delete", s["name"])
    return {"ok": True}


@router.post("/schedules/{sid}/run", tags=["schedules"])
def schedule_run(sid: int, request: Request, user: str = Depends(api_role("operator")),
                 db: Database = Depends(get_db), settings=Depends(get_settings)):
    """Zeitplan sofort ausführen (Jobs/Rollout anlegen bzw. Bericht senden)."""
    s = _schedule_or_404(db, sid)
    require_schedule(db, user, s)
    jobs = scheduling.run_schedule(db, s, settings, notifier=request.app.state.notifier, force=True)
    db.audit(user, "schedule.run", s["name"])
    out = _schedule_out(db, _schedule_or_404(db, sid))
    return {"result": out["last_result"], "jobs": jobs, "schedule": out}


def _set_enabled(db: Database, table: str, oid: int, enabled: bool) -> None:
    db.execute(f"UPDATE {table} SET enabled = ? WHERE id = ?", (1 if enabled else 0, oid))


@router.post("/schedules/{sid}/enable", tags=["schedules"])
def schedule_enable(sid: int, user: str = Depends(api_role("operator")), db: Database = Depends(get_db)):
    s = _schedule_or_404(db, sid)
    require_schedule(db, user, s)
    _set_enabled(db, "schedules", sid, True)
    db.audit(user, "schedule.enable", s["name"])
    return _schedule_out(db, _schedule_or_404(db, sid))


@router.post("/schedules/{sid}/disable", tags=["schedules"])
def schedule_disable(sid: int, user: str = Depends(api_role("operator")), db: Database = Depends(get_db)):
    s = _schedule_or_404(db, sid)
    require_schedule(db, user, s)
    _set_enabled(db, "schedules", sid, False)
    db.audit(user, "schedule.disable", s["name"])
    return _schedule_out(db, _schedule_or_404(db, sid))


# --------------------------------------------------------------------------
# Wartungsfenster
# --------------------------------------------------------------------------

def _window_out(db: Database, w: dict) -> dict:
    local = datetime.fromtimestamp(time.time(), scheduling.timezone(db))
    return {"id": w["id"], "name": w["name"], "enabled": bool(w["enabled"]), "profile": w["profile"],
            "days": _days(w["days"]), "start": w["start"], "duration_minutes": w["duration"],
            "job_types": [t for t in w["job_types"].split(",") if t],
            "when": f"{scheduling.days_label(w['days'])} {w['start']} für {w['duration'] / 60:g} h",
            "open": bool(w["enabled"]) and scheduling.window_open(w, local),
            "next_start": _iso(scheduling.window_next(w, local)), "created_by": w["created_by"],
            "created_at": w["created_at"]}


def _window_or_404(db: Database, wid: int) -> dict:
    w = db.one("SELECT * FROM maintenance_windows WHERE id = ?", (wid,))
    if not w:
        _not_found("Wartungsfenster")
    return w


class WindowRequest(BaseModel):
    name: str
    days: list[int] | str = []
    start: str = ""                     # HH:MM
    duration_hours: float = 2           # 0,25 – 24
    job_types: list[str] = ["reboot"]   # aus scheduling.GATEABLE
    profile: str = ""                   # leer = alle Hosts

    def form(self) -> dict:
        return {**self.model_dump(), "duration_hours": str(self.duration_hours)}


@router.get("/maintenance-windows", tags=["schedules"], dependencies=[viewer])
def windows_list(db: Database = Depends(get_db)):
    return [_window_out(db, w) for w in db.query("SELECT * FROM maintenance_windows ORDER BY name")]


@router.post("/maintenance-windows", tags=["schedules"])
def window_create(req: WindowRequest, user: str = Depends(api_role("operator")), db: Database = Depends(get_db)):
    try:
        w = scheduling.clean_window(req.form())
    except ValueError as e:
        _bad(e)
    wid = scheduling.save_window(db, w, user)
    db.audit(user, "window.create", f"{w['name']}: {w['days']} {w['start']} {w['duration']} min")
    return _window_out(db, _window_or_404(db, wid))


@router.get("/maintenance-windows/{wid}", tags=["schedules"], dependencies=[viewer])
def window_get(wid: int, db: Database = Depends(get_db)):
    return _window_out(db, _window_or_404(db, wid))


@router.put("/maintenance-windows/{wid}", tags=["schedules"])
def window_update(wid: int, req: WindowRequest, user: str = Depends(api_role("operator")),
                  db: Database = Depends(get_db)):
    _window_or_404(db, wid)
    try:
        w = scheduling.clean_window(req.form())
    except ValueError as e:
        _bad(e)
    scheduling.save_window(db, w, user, wid)
    db.audit(user, "window.update", f"{w['name']}: {w['days']} {w['start']} {w['duration']} min")
    return _window_out(db, _window_or_404(db, wid))


@router.delete("/maintenance-windows/{wid}", tags=["schedules"])
def window_delete(wid: int, user: str = Depends(api_role("operator")), db: Database = Depends(get_db)):
    w = _window_or_404(db, wid)
    db.execute("DELETE FROM maintenance_windows WHERE id = ?", (wid,))
    db.audit(user, "window.delete", w["name"])
    return {"ok": True}


@router.post("/maintenance-windows/{wid}/enable", tags=["schedules"])
def window_enable(wid: int, user: str = Depends(api_role("operator")), db: Database = Depends(get_db)):
    w = _window_or_404(db, wid)
    _set_enabled(db, "maintenance_windows", wid, True)
    db.audit(user, "window.enable", w["name"])
    return _window_out(db, _window_or_404(db, wid))


@router.post("/maintenance-windows/{wid}/disable", tags=["schedules"])
def window_disable(wid: int, user: str = Depends(api_role("operator")), db: Database = Depends(get_db)):
    """Deaktivieren: zurückgehaltene Jobs laufen sofort."""
    w = _window_or_404(db, wid)
    _set_enabled(db, "maintenance_windows", wid, False)
    db.audit(user, "window.disable", w["name"])
    return _window_out(db, _window_or_404(db, wid))


# --------------------------------------------------------------------------
# Rollouts
# --------------------------------------------------------------------------

def _rollout_out(r: dict) -> dict:
    out = {k: v for k, v in r.items() if k not in ("waves_json", "params_json", "checks_json")}
    out["state_label"] = rollouts.STATES.get(r["state"], r["state"])
    if "params" not in out:
        out["params"] = json.loads(r["params_json"] or "{}")
    if out.get("log"):
        out["log"] = usertz.log_text(out["log"], r.get("created_at"))
    return out


def _rollout_or_404(db: Database, rid: int) -> dict:
    r = rollouts.get(db, rid)
    if not r:
        _not_found("Rollout")
    return r


class RolloutRequest(JobFields):
    name: str = ""                      # leer = Name der Aktion


@router.get("/rollouts", tags=["rollouts"], dependencies=[viewer])
def rollouts_list(limit: int = 100, db: Database = Depends(get_db)):
    """Rollouts (neueste zuerst) mit Fortschritt (total/done); Protokoll und Hosts unter GET /rollouts/{id}."""
    return [{k: v for k, v in _rollout_out(r).items() if k != "log"}
            for r in rollouts.list_rollouts(db, max(1, min(limit, 1000)))]


@router.post("/rollouts", tags=["rollouts"])
def rollout_create(req: RolloutRequest, user: str = Depends(api_role("operator")), db: Database = Depends(get_db),
                   settings=Depends(get_settings)):
    """Rollout anlegen und erste Welle starten. Hosts nur aus den Gruppen, die der Benutzer steuern darf."""
    try:
        rid, info = rollouts.create(db, settings, user, {**req.form(), "name": req.name})
    except ValueError as e:
        _bad(e)
    db.audit(user, "rollout.start", f"#{rid} {info['name']}: {pl_count(info['hosts'], 'Host|Hosts')}, {pl_count(info['waves'], 'Welle|Wellen')}")
    return _rollout_out(_rollout_or_404(db, rid))


@router.get("/rollouts/{rid}", tags=["rollouts"], dependencies=[viewer])
def rollout_get(rid: int, db: Database = Depends(get_db)):
    """Rollout mit Wellen, Zustand, Hosts (Welle, Status, Job) und Protokoll."""
    return _rollout_out(_rollout_or_404(db, rid))


@router.post("/rollouts/{rid}/resume", tags=["rollouts"])
def rollout_resume(rid: int, user: str = Depends(api_role("operator")), db: Database = Depends(get_db)):
    """Angehaltenen Rollout fortsetzen (fehlgeschlagene Hosts werden übergangen)."""
    r = _rollout_or_404(db, rid)
    require_rollout(db, user, rid)
    if r["state"] != "paused":
        raise HTTPException(status_code=409, detail=f"Rollout ist nicht angehalten ({rollouts.STATES[r['state']]})")
    rollouts.resume(db, rid, user)
    db.audit(user, "rollout.resume", f"#{rid} {r['name']}")
    return _rollout_out(_rollout_or_404(db, rid))


@router.post("/rollouts/{rid}/cancel", tags=["rollouts"])
def rollout_cancel(rid: int, user: str = Depends(api_role("operator")), db: Database = Depends(get_db)):
    r = _rollout_or_404(db, rid)
    require_rollout(db, user, rid)
    if r["state"] in ("done", "cancelled"):
        raise HTTPException(status_code=409, detail=f"Rollout ist bereits {rollouts.STATES[r['state']]}")
    rollouts.cancel(db, rid, user)
    db.audit(user, "rollout.cancel", f"#{rid} {r['name']}")
    return _rollout_out(_rollout_or_404(db, rid))


# --------------------------------------------------------------------------
# Hostgruppen (Liste: GET /api/v1/groups in api.py)
# --------------------------------------------------------------------------

def _group_out(db: Database, g: dict) -> dict:
    t = teams.get_team(db, g["team_id"]) if g.get("team_id") else None
    return {"id": g["id"], "name": g["name"], "description": g["description"], "rules": g["rules"],
            "team": {"id": t["id"], "name": t["name"]} if t else None,
            "hosts": _host_refs(groups.members(db, g)),
            "used_by_schedule": groups.used_by_schedule(db, g["name"])}


def _group_or_404(db: Database, gid: str) -> dict:
    g = groups.get_group(db, gid)
    if not g:
        _not_found("Gruppe")
    return g


class GroupRequest(BaseModel):
    name: str
    description: str = ""
    # tags, profiles, categories, packages, hostnames, os, hosts, only_tags, exclude_hosts (Listen oder Text)
    rules: dict[str, list[str] | str] = {}


def _save_group(db: Database, user: str, req: GroupRequest, gid: int | None) -> dict:
    unknown = set(req.rules) - set(groups.RULE_KEYS)
    if unknown:
        _bad(ValueError(f"Unbekannte Regel: {', '.join(sorted(unknown))} (erlaubt: {', '.join(groups.RULE_KEYS)})"))
    try:
        data = groups.clean({"name": req.name, "description": req.description, **req.rules})
    except ValueError as e:
        _bad(e)
    other = groups.get_group(db, data["name"])
    if other and other["id"] != gid:
        raise HTTPException(status_code=409, detail="Name bereits vergeben")
    gid = groups.save(db, data, gid)
    db.audit(user, "group.save", data["name"])
    return _group_out(db, groups.get_group(db, gid))


@router.post("/groups/preview", tags=["groups"])
def group_preview(rules: dict = Body(...), user: str = Depends(api_role("admin")), db: Database = Depends(get_db)):
    """Welche Hosts würden diese (noch nicht gespeicherten) Regeln treffen? Aufbau wie `rules` bei POST /groups
    (Listen oder mehrzeiliger Text). → {"count", "hosts": [{"id", "hostname"}]} (höchstens 200)."""
    hosts = groups.preview(db, rules)
    return {"count": len(hosts), "hosts": [{"id": h["id"], "hostname": h["hostname"]} for h in hosts[:200]]}


@router.post("/groups", tags=["groups"])
def group_create(req: GroupRequest, user: str = Depends(api_role("admin")), db: Database = Depends(get_db)):
    return _save_group(db, user, req, None)


@router.get("/groups/{gid}", tags=["groups"], dependencies=[viewer])
def group_get(gid: str, db: Database = Depends(get_db)):
    """Gruppe per ID oder Name, mit Regeln, Team und aktuellen Mitgliedern."""
    return _group_out(db, _group_or_404(db, gid))


@router.put("/groups/{gid}", tags=["groups"])
def group_update(gid: str, req: GroupRequest, user: str = Depends(api_role("admin")), db: Database = Depends(get_db)):
    """Regeln/Name ändern (ersetzt alle Regeln). Umbenennen zieht Zeitpläne und Benutzerrechte mit."""
    g = _group_or_404(db, gid)
    return _save_group(db, user, req, g["id"])


@router.delete("/groups/{gid}", tags=["groups"])
def group_delete(gid: str, user: str = Depends(api_role("admin")), db: Database = Depends(get_db)):
    g = _group_or_404(db, gid)
    used = groups.used_by_schedule(db, g["name"])
    if used:
        raise HTTPException(status_code=409, detail=f"Gruppe wird im Zeitplan „{used}“ verwendet")
    groups.delete(db, g["id"])
    db.audit(user, "group.delete", g["name"])
    return {"ok": True}


class GroupMaintenanceRequest(BaseModel):
    duration: str = "2h"        # 90 / 90m / 2h / 1d
    reason: str = ""


@router.post("/groups/{gid}/maintenance", tags=["groups"])
def group_maintenance_start(gid: str, req: GroupMaintenanceRequest, user: str = Depends(api_role("operator")),
                            db: Database = Depends(get_db)):
    """Wartungsmodus für alle Hosts der Gruppe, die der Benutzer steuern darf."""
    g = _group_or_404(db, gid)
    try:
        hosts = maintenance.group_action(db, g, user, "start", req.duration, req.reason)
    except ValueError as e:
        _bad(e)
    db.audit(user, "group.maintenance", f"{g['name']}: {pl_count(len(hosts), 'Host|Hosts')} {req.reason.strip()[:200]}")
    return {"hosts": _host_refs(hosts)}


@router.delete("/groups/{gid}/maintenance", tags=["groups"])
def group_maintenance_stop(gid: str, user: str = Depends(api_role("operator")), db: Database = Depends(get_db)):
    g = _group_or_404(db, gid)
    hosts = maintenance.group_action(db, g, user, "stop")
    db.audit(user, "group.maintenance_stop", f"{g['name']}: {pl_count(len(hosts), 'Host|Hosts')}")
    return {"hosts": _host_refs(hosts)}


class TeamRef(BaseModel):
    team: str | int | None = None   # Name oder ID; leer/None = kein Team


def _team_or_400(db: Database, team) -> dict | None:
    if team in (None, ""):
        return None
    t = teams.get_team(db, str(team))
    if not t:
        _bad(ValueError("Team gibt es nicht"))
    return t


@router.put("/groups/{gid}/team", tags=["groups"])
def group_team(gid: str, req: TeamRef, user: str = Depends(api_role("admin")), db: Database = Depends(get_db)):
    """Verantwortliches Team der Gruppe (gilt für alle Hosts der Gruppe ohne eigenes Team)."""
    g = _group_or_404(db, gid)
    t = _team_or_400(db, req.team)
    teams.set_group_team(db, g["id"], t)
    db.audit(user, "group.team", f"{g['name']}: {t['name'] if t else '–'}")
    return _group_out(db, groups.get_group(db, g["id"]))


def _host_or_404(db: Database, host_id: str) -> dict:
    host = db.get_host(host_id)
    if not host:
        _not_found("Host")
    return host


@router.get("/hosts/{host_id}/groups", tags=["groups"], dependencies=[viewer])
def host_groups_get(host_id: str, db: Database = Depends(get_db)):
    """Gruppen des Hosts (über Regeln oder direkt) und die, denen er direkt zugewiesen ist."""
    host = _host_or_404(db, host_id)
    direct = [g["name"] for g in groups.list_groups(db)
              if host["hostname"] in (g["rules"].get("hosts") or []) or host_id in (g["rules"].get("hosts") or [])]
    return {"groups": groups.groups_of_host(db, host_id), "direct": direct}


class HostGroupsRequest(BaseModel):
    groups: list[str]


@router.put("/hosts/{host_id}/groups", tags=["groups"])
def host_groups_set(host_id: str, req: HostGroupsRequest, user: str = Depends(api_role("admin")),
                    db: Database = Depends(get_db)):
    """Host direkt genau diesen Gruppen zuweisen (als „fester Host“); Regel-Mitgliedschaften bleiben."""
    host = _host_or_404(db, host_id)
    known = {g["name"] for g in groups.list_groups(db)}
    unknown = sorted(set(req.groups) - known)
    if unknown:
        _bad(ValueError(f"Gruppe gibt es nicht: {', '.join(unknown)}"))
    wanted = set(req.groups)
    changed = groups.assign_host(db, host, wanted)
    db.audit(user, "group.assign", f"{host['hostname']}: {', '.join(sorted(wanted)) or '–'}")
    return {"changed": changed, **host_groups_get(host_id, db)}


# --------------------------------------------------------------------------
# Teams
# --------------------------------------------------------------------------

def _team_out(t: dict, admin: bool) -> dict:
    hooks = teams.webhooks(t)
    slack = next((h["url"] for h in hooks if h["type"] == "slack"), "")
    out = {"id": t["id"], "name": t["name"], "description": t["description"],
           "contact": t.get("contact") or "",
           "emails": [e for e in (t["emails"] or "").split(",") if e],
           "member_users": [u for u in (t.get("member_users") or "").split(",") if u],
           "recipients": t.get("recipients", []),
           "webhooks": [{"type": h["type"], "url": h["url"] if admin else "***"} for h in hooks],
           "slack_webhook": (slack if admin else "***") if slack else "",
           "created_at": t["created_at"]}
    if "members" in t:
        out["hosts"] = [{"id": h["id"], "hostname": h["hostname"], "via": h["via"]} for h in t["members"]]
        out["vms"] = [{"cluster_id": v["cluster_id"], "vmid": v["vmid"], "name": v["name"]} for v in t["vms"]]
    return out


def _is_admin(request: Request) -> bool:
    return has_role(api_user(request)["role"], "admin")


@router.get("/teams", tags=["teams"], dependencies=[viewer])
def teams_list(request: Request, db: Database = Depends(get_db)):
    """Teams mit ihren Hosts (direkt, über eine Gruppe oder eine Regel) und VMs ohne Agent, dazu die Hosts ohne Team."""
    tlist, without = teams.overview(db)
    admin = _is_admin(request)
    return {"teams": [_team_out(t, admin) for t in tlist], "hosts_without_team": _host_refs(without),
            "group_teams": [{"group": g["name"], "team_id": g["team_id"]}
                            for g in groups.list_groups(db) if g.get("team_id")]}


def _team_full(db: Database, tid: int, admin: bool) -> dict:
    t = next((t for t in teams.overview(db)[0] if t["id"] == tid), None)
    if not t:
        _not_found("Team")
    return _team_out(t, admin)


@router.get("/teams/{tid}", tags=["teams"], dependencies=[viewer])
def team_get(tid: str, request: Request, db: Database = Depends(get_db)):
    """Team per ID oder Name."""
    t = teams.get_team(db, tid)
    if not t:
        _not_found("Team")
    return _team_full(db, t["id"], _is_admin(request))


class TeamWebhook(BaseModel):
    type: str = Field("slack", description="slack | teams (Microsoft Teams) | webhook (JSON)")
    url: str


class TeamRequest(BaseModel):
    name: str
    description: str = ""
    contact: str | None = Field(None, description="Ansprechpartner für Hosts ohne eigenen; weglassen = unverändert")
    member_users: list[str] = Field([], description="syschecker-Benutzer; ihre E-Mail wird beim Versand nachgeschlagen")
    emails: list[str] | str = Field([], description="weitere Adressen ohne Konto (Verteiler, Gruppenpostfach)")
    webhooks: list[TeamWebhook] = []
    slack_webhook: str = Field("", description="veraltet – wie ein Eintrag in webhooks mit type slack")


def _save_team(db: Database, user: str, req: TeamRequest, tid: int | None) -> dict:
    try:
        data = teams.clean({**req.model_dump(), "emails": req.emails if isinstance(req.emails, str)
                            else ",".join(req.emails)}, known_users={u["username"] for u in db.list_users()})
    except ValueError as e:
        _bad(e)
    clash = db.one("SELECT id FROM teams WHERE name = ? AND id != ?", (data["name"], tid or 0))
    if clash:
        raise HTTPException(status_code=409, detail=f"Team „{data['name']}“ gibt es schon")
    tid = teams.save(db, data, tid)
    db.audit(user, "team.save", f"{data['name']}: {data['emails']}")
    return _team_full(db, tid, True)


@router.post("/teams", tags=["teams"])
def team_create(req: TeamRequest, user: str = Depends(api_role("admin")), db: Database = Depends(get_db)):
    """Team anlegen: Mitglieder (syschecker-Benutzer), weitere E-Mail-Adressen und Webhooks (Slack, Microsoft
    Teams, JSON). recipients in der Antwort = tatsächliche E-Mail-Empfänger."""
    return _save_team(db, user, req, None)


@router.put("/teams/{tid}", tags=["teams"])
def team_update(tid: str, req: TeamRequest, user: str = Depends(api_role("admin")), db: Database = Depends(get_db)):
    t = teams.get_team(db, tid)
    if not t:
        _not_found("Team")
    return _save_team(db, user, req, t["id"])


@router.delete("/teams/{tid}", tags=["teams"])
def team_delete(tid: str, user: str = Depends(api_role("admin")), db: Database = Depends(get_db)):
    """Team löschen; Hosts und Gruppen verlieren die Zuordnung."""
    t = teams.get_team(db, tid)
    if not t:
        _not_found("Team")
    teams.delete(db, t["id"])
    db.audit(user, "team.delete", t["name"])
    return {"ok": True}


class TeamRuleRequest(BaseModel):
    team: str | int = Field(..., description="Name oder ID")
    roles: list[str] = Field([], description="client | server")
    systems: list[str] = Field([], description="linux | windows | macos | ios")
    names: list[str] = Field([], description="reguläre Ausdrücke für den Namen, Groß-/Kleinschreibung egal")
    tags: list[str] = []
    networks: list[str] = Field([], description="Netze der Hauptadresse, z. B. 192.0.2.0/24")


def _rule_out(r: dict) -> dict:
    return {"id": r["id"], "team_id": r["team_id"], "team": r["team"], "text": r["text"], **r["rules"]}


def _save_rule(db: Database, user: str, req: TeamRuleRequest, rid: int | None) -> dict:
    t = _team_or_400(db, req.team)
    if not t:
        _bad(ValueError("Team auswählen"))
    try:
        rules = teamrules.clean(req.model_dump())
    except ValueError as e:
        _bad(e)
    rid = teamrules.save(db, t["id"], rules, rid)
    db.audit(user, "team.rule", f"{teamrules.describe(rules)} -> {t['name']}")
    return _rule_out(teamrules.get(db, rid))


@router.get("/team-rules", tags=["teams"], dependencies=[viewer])
def team_rules(db: Database = Depends(get_db)):
    """Automatische Zuordnung in ihrer Reihenfolge: Für Maschinen ohne eigenes Team und ohne Gruppe mit Team gilt die
    erste passende Regel. Innerhalb eines Merkmals reicht ein Treffer, mehrere Merkmale müssen alle zutreffen."""
    return [_rule_out(r) for r in teamrules.list_rules(db)]


@router.post("/team-rules", tags=["teams"])
def team_rule_create(req: TeamRuleRequest, user: str = Depends(api_role("admin")), db: Database = Depends(get_db)):
    """Regel anlegen (kommt ans Ende), z. B. Standard-Team für Clients: {"team": "IT-Support", "roles": ["client"]}."""
    return _save_rule(db, user, req, None)


class TeamRuleOrder(BaseModel):
    ids: list[int]


@router.put("/team-rules/order", tags=["teams"])
def team_rule_order(req: TeamRuleOrder, user: str = Depends(api_role("admin")), db: Database = Depends(get_db)):
    """Reihenfolge setzen: {"ids": [3, 1, 2]}; nicht genannte Regeln bleiben dahinter."""
    teamrules.reorder(db, req.ids)
    db.audit(user, "team.rule", "Reihenfolge geändert")
    return team_rules(db)


@router.put("/team-rules/{rid}", tags=["teams"])
def team_rule_update(rid: int, req: TeamRuleRequest, user: str = Depends(api_role("admin")),
                     db: Database = Depends(get_db)):
    if not teamrules.get(db, rid):
        _not_found("Regel")
    return _save_rule(db, user, req, rid)


@router.delete("/team-rules/{rid}", tags=["teams"])
def team_rule_delete(rid: int, user: str = Depends(api_role("admin")), db: Database = Depends(get_db)):
    r = teamrules.get(db, rid)
    if not r:
        _not_found("Regel")
    teamrules.delete(db, rid)
    db.audit(user, "team.rule", f"gelöscht: {r['text']} -> {r['team']}")
    return {"ok": True}


def _owner_out(db: Database, host_id: str) -> dict:
    h = db.one("SELECT team_id, contact, location, notes FROM hosts WHERE id = ?", (host_id,))
    eff = teams.team_for_host(db, host_id)
    return {"team_id": h["team_id"], "contact": h["contact"] or "", "location": h["location"] or "",
            "notes": h["notes"] or "", "effective_contact": teams.contact_of(h["contact"], eff)[0],
            "effective_team": {"id": eff["id"], "name": eff["name"], "via": eff["via"]} if eff else None}


@router.get("/hosts/{host_id}/owner", tags=["teams"], dependencies=[viewer])
def host_owner_get(host_id: str, db: Database = Depends(get_db)):
    """Verantwortung: direkt zugewiesenes Team, wirksames Team (ggf. über Gruppe oder Regel), Kontakt, Standort, Notizen.
    `effective_contact` = eigener Ansprechpartner, sonst der des Teams."""
    _host_or_404(db, host_id)
    return _owner_out(db, host_id)


class OwnerRequest(BaseModel):
    team: str | int | None = None   # Name oder ID; leer = keins
    contact: str = ""
    location: str = ""
    notes: str = ""


@router.put("/hosts/{host_id}/owner", tags=["teams"])
def host_owner_set(host_id: str, req: OwnerRequest, user: str = Depends(api_role("operator")),
                   db: Database = Depends(get_db)):
    """Team, Ansprechpartner, Standort und Notizen des Hosts setzen (ersetzt alle vier Felder)."""
    host = _host_or_404(db, host_id)
    require_host(db, user, host_id)
    t = _team_or_400(db, req.team)
    teams.set_host_owner(db, host_id, t, req.contact, req.location, req.notes)
    db.audit(user, "host.owner", f"{host['hostname']}: Team {t['name'] if t else '–'}, {req.location.strip()[:100]}")
    return _owner_out(db, host_id)
