"""Zeitpläne und Wartungsfenster.

- **Zeitplan**: legt an festen Wochentagen zu einer Uhrzeit Jobs für eine Hostauswahl an
  (z. B. „Sicherheitsupdates jede Nacht um 03:00", „Neustart sonntags 04:00 für Hosts mit ausstehendem Neustart").
- **Wartungsfenster**: Jobs der gewählten Arten (Standard: Neustart) werden nur innerhalb des Fensters an den
  Agent ausgeliefert. Außerhalb bleiben sie „wartend" – auch wenn sie manuell angelegt wurden, außer beim
  Anlegen wurde „sofort (Wartungsfenster ignorieren)" gewählt. Gibt es für einen Host kein passendes Fenster,
  läuft alles sofort.
"""

from __future__ import annotations

import json
import logging
import threading
import time
from datetime import datetime, timedelta
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from . import dates, standby
from .db import JOB_TYPES, PVE_REASON, UPDATE_JOB_TYPES, Database, pve_job_allowed
from .plural import count as pl_count

log = logging.getLogger("syschecker.scheduler")

WEEKDAYS = ["Mo", "Di", "Mi", "Do", "Fr", "Sa", "So"]
DEFAULT_TZ = "Europe/Berlin"
# Jobarten, die ein Wartungsfenster zurückhalten kann
GATEABLE = ("reboot", "upgrade", "full_upgrade", "install", "remove", "autoremove", "compose_update",
            "container_restart", "container_stop", "network_apply", "agent_update", "user_ensure")
TARGETS = {"all": "alle Hosts", "security": "mit Sicherheitsupdates", "updates": "mit Updates",
           "reboot": "mit ausstehendem Neustart", "held": "mit zurückgestellten Updates", "profile": "mit Profil",
           "agent_outdated": "mit veraltetem Agent",
           "group": "aus Gruppe"}
CATCH_UP = 6 * 3600   # verpasste Termine (Server war aus) werden bis zu 6 h nachgeholt
# Aktionen, die der Server selbst ausführt (kein Job auf den Hosts)
SERVER_ACTIONS = {"update_report": "Update-Bericht senden (E-Mail/Slack)",
                  "patch_report": "Patch-Bericht des Vormonats (PDF per E-Mail, einmal im Monat)",
                  "backup_report": "Sicherungsbericht des Vormonats (PDF per E-Mail, einmal im Monat)"}


# --------------------------------------------------------------------------
# Update-Sperre
# --------------------------------------------------------------------------

def updates_locked_globally(db: Database) -> bool:
    """Automatische (zeitgesteuerte) Paketänderungen sind global gesperrt."""
    return db.get_setting("updates_locked") == "1"


def update_lock_reason(host: dict, jtype: str, explicit: bool = False) -> str | None:
    """Sperre eines Hosts für Paketänderungen (gilt auch für manuell angelegte Jobs). Proxmox-Nodes sind für alles
    gesperrt außer lesenden Aufträgen (explicit: ein Admin löst einen erlaubten Auftrag für genau diesen Node aus)."""
    if host and host.get("pve_node") and not pve_job_allowed(jtype, explicit):
        return PVE_REASON
    if jtype in UPDATE_JOB_TYPES and host.get("update_lock"):
        return host.get("update_lock_reason") or "Updates für diesen Host gesperrt"
    return None


# --------------------------------------------------------------------------
# Hilfen
# --------------------------------------------------------------------------

def timezone(db: Database) -> ZoneInfo:
    name = db.get_setting("timezone") or DEFAULT_TZ
    try:
        return ZoneInfo(name)
    except (ZoneInfoNotFoundError, ValueError):
        return ZoneInfo("UTC")


def parse_days(value) -> list[int]:
    if isinstance(value, str):
        value = [v for v in value.replace(" ", "").split(",") if v != ""]
    days = sorted({int(v) for v in value or []})
    if not days or any(d < 0 or d > 6 for d in days):
        raise ValueError("Mindestens einen Wochentag wählen")
    return days


def parse_time(value: str) -> tuple[int, int]:
    try:
        h, m = (int(x) for x in (value or "").strip().split(":"))
    except ValueError:
        raise ValueError("Uhrzeit im Format HH:MM angeben")
    if not (0 <= h <= 23 and 0 <= m <= 59):
        raise ValueError("Uhrzeit im Format HH:MM angeben")
    return h, m


def days_label(days: str) -> str:
    d = parse_days(days)
    if d == list(range(7)):
        return "täglich"
    if d == list(range(5)):
        return "Mo–Fr"
    return ", ".join(WEEKDAYS[i] for i in d)


def _occurrences(days: str, hhmm: str, around: datetime, back: int = 8, forward: int = 8):
    """Termine (lokale Zeit) um einen Zeitpunkt herum, aufsteigend."""
    h, m = parse_time(hhmm)
    wanted = set(parse_days(days))
    base = around.replace(hour=h, minute=m, second=0, microsecond=0)
    for offset in range(-back, forward + 1):
        t = base + timedelta(days=offset)
        if t.weekday() in wanted:
            yield t


# --------------------------------------------------------------------------
# Wartungsfenster
# --------------------------------------------------------------------------

def windows_for(db: Database, host: dict, jtype: str) -> list[dict]:
    out = []
    for w in db.query("SELECT * FROM maintenance_windows WHERE enabled = 1"):
        if jtype not in w["job_types"].split(","):
            continue
        if w["profile"] and w["profile"] != (host.get("profile") or ""):
            continue
        out.append(w)
    return out


def window_open(w: dict, now_local: datetime) -> bool:
    for start in _occurrences(w["days"], w["start"], now_local, back=2, forward=0):
        if start <= now_local < start + timedelta(minutes=w["duration"]):
            return True
    return False


def window_next(w: dict, now_local: datetime) -> datetime | None:
    return next((s for s in _occurrences(w["days"], w["start"], now_local, back=0) if s > now_local), None)


def hold(db: Database, host: dict, jtype: str, now: float | None = None) -> datetime | None:
    """None = Job darf jetzt laufen; sonst Beginn des nächsten passenden Wartungsfensters."""
    wins = windows_for(db, host, jtype)
    if not wins:
        return None
    local = datetime.fromtimestamp(now or time.time(), timezone(db))
    if any(window_open(w, local) for w in wins):
        return None
    nexts = [n for n in (window_next(w, local) for w in wins) if n]
    return min(nexts) if nexts else None


REBOOT_WAIT = 30 * 60      # so lange höchstens auf den Neustart warten, dann trotzdem ausliefern


def after_reboot(db: Database, host: dict, job: dict) -> bool:
    """Job mit „after_job“ erst ausliefern, wenn jener Job erledigt ist; mit „after_reboot_job“ erst, wenn der
    Neustart-Job fertig ist und der Host danach neu gebootet hat (boot_time nach dem Job). Scheitert der Neustart oder dauert es zu lange, geht er trotzdem raus – der Agent
    entfernt ohnehin nie den laufenden oder einen neueren Kernel."""
    params = job.get("params")
    if params is None:
        try:
            params = json.loads(job.get("params_json") or "{}")
        except ValueError:
            params = {}
    after = (params or {}).get("after_job")         # erst, wenn dieser Job erledigt ist (Reihenfolge)
    if after:
        prev = db.get_job(int(after))
        if prev and prev["status"] in ("pending", "running"):
            return False
    rid = (params or {}).get("after_reboot_job")
    if not rid:
        return True
    rj = db.get_job(int(rid))
    if not rj or rj["status"] in ("failed", "cancelled"):
        return True
    if rj["status"] in ("pending", "running"):
        return False
    fresh = db.get_host(host["id"]) or host
    boot = int(((fresh.get("facts") or {}).get("boot_time")) or 0)
    return boot > (rj["finished_at"] or 0) or time.time() - (rj["finished_at"] or 0) > REBOOT_WAIT


def waits_for_guarded(db: Database, job: dict) -> str:
    """Eingereihter Job (wait_guarded), solange Sicherungen, Wiederherstellungen oder Umzüge laufen -> was läuft, sonst ''."""
    params = job.get("params")
    if not isinstance(params, dict):
        try:
            params = json.loads(job.get("params_json") or "{}")
        except ValueError:
            params = {}
    if not params.get("wait_guarded"):
        return ""
    from . import tasks
    busy = tasks.running_guarded(db)
    return tasks.guarded_text(busy) if busy else ""


def deliver_filter(db: Database, host: dict, now: float | None = None):
    """Für Database.claim_jobs: hält Jobs außerhalb ihres Wartungsfensters zurück und – bei Proxmox-VMs –
    Update-Jobs, bis der Snapshot davor fertig ist."""
    from . import safety

    def deliver(job: dict) -> bool:
        # erlaubte Aufträge an Proxmox-Nodes wurden beim Anlegen schon geprüft (nur ausdrücklich vom Admin)
        if update_lock_reason(host, job["type"], explicit=True):
            return False                      # Sperre gilt auch für "sofort"
        if waits_for_guarded(db, job):
            return False                      # „Aktualisieren“ von syschecker selbst: erst nach Sicherungen/Tests
        if not after_reboot(db, host, job):
            return False                      # z. B. alte Kernel entfernen: erst nach dem Neustart
        # Clients: keine Wartungsfenster – Jobs gehen raus, sobald der Client sich meldet; war er offline, als der
        # Job fällig wurde, erst ein paar Minuten nach dem Wiederkommen (Einstellung „Clients“)
        if not job.get("immediate") and host.get("role") != "client" and hold(db, host, job["type"], now) is not None:
            return False
        from .clients import reconnect_wait
        if reconnect_wait(db, host, job, now) is not None:
            return False
        return safety.gate(db, host, job)
    return deliver


def annotate_jobs(db: Database, jobs: list[dict]) -> list[dict]:
    """Wartende Jobs mit dem Beginn ihres Wartungsfensters versehen (für die Anzeige)."""
    from .safety import job_note
    hosts: dict = {}
    for j in jobs:
        j["snapshot_note"] = job_note(j)
        if j.get("status") != "pending":
            continue
        host = hosts.setdefault(j["host_id"], db.get_host(j["host_id"]) or {})
        reason = update_lock_reason(host, j["type"], explicit=True)
        if reason:
            j["held_until"] = f"– Host gesperrt: {reason}"
            continue
        busy = waits_for_guarded(db, j)
        if busy:
            j["held_until"] = f"bis fertig ist: {busy} – geplant, startet danach automatisch"
            continue
        if j.get("immediate"):
            continue
        if host.get("role") == "client":
            from .clients import reconnect_wait
            start = reconnect_wait(db, host, j)
            if start:
                j["held_until"] = f"– Client wieder online, startet um {datetime.fromtimestamp(start):%H:%M}"
            elif time.time() - (host.get("last_seen") or 0) > 300:
                j["held_until"] = "– Client offline, läuft nach dem Wiederkommen"
            continue
        when = hold(db, host, j["type"])
        if when:
            j["held_until"] = f"auf Wartungsfenster {WEEKDAYS[when.weekday()]} {dates.moment(when)}"
    return jobs


# --------------------------------------------------------------------------
# Zeitpläne
# --------------------------------------------------------------------------

def next_run(sched: dict, db: Database, now: float | None = None) -> datetime | None:
    if not sched["enabled"]:
        return None
    now = now or time.time()
    local = datetime.fromtimestamp(now, timezone(db))
    return next((t for t in _occurrences(sched["days"], sched["time"], local, back=0) if t.timestamp() > now), None)


def due(sched: dict, db: Database, now: float) -> datetime | None:
    """Letzter fälliger Termin, der noch nicht ausgeführt wurde (höchstens CATCH_UP alt)."""
    local = datetime.fromtimestamp(now, timezone(db))
    # über Zeitstempel vergleichen, nicht über die Uhrzeit: bei der Sommerzeit-Umstellung gibt es 02:30 nicht
    # (wird zu 03:30) – ein Vergleich der Uhrzeiten hätte den Termin von 03:00 bis 03:30 bei jedem Tick ausgelöst
    past = [t for t in _occurrences(sched["days"], sched["time"], local, forward=0) if t.timestamp() <= now]
    if not past:
        return None
    last = past[-1]
    ts = last.timestamp()
    if now - ts > CATCH_UP or ts <= max(sched["last_run"] or 0, sched["created_at"]):
        return None
    return last


def update_report(db: Database, hosts: list[dict], always: bool = False) -> tuple[str, str] | None:
    """Bericht über veraltete Pakete: (Titel, Text) oder None, wenn nichts zu berichten ist."""
    rows = []
    for h in sorted(hosts, key=lambda x: (-(x.get("security_count") or 0), -(x.get("update_count") or 0))):
        if not h.get("update_count"):
            continue
        sec = [r["name"] for r in db.query("SELECT name FROM updates WHERE host_id = ? AND security = 1 ORDER BY name",
                                           (h["id"],))]
        line = f"{h['hostname']}: {pl_count(h['update_count'], 'Update|Updates')}, davon {len(sec)} Sicherheit"
        if sec:
            line += " (" + ", ".join(sec[:8]) + (" …" if len(sec) > 8 else "") + ")"
        if h.get("update_lock"):
            line += " [Updates gesperrt]"
        rows.append(line)
    if not rows and not always:
        return None
    sec_hosts = sum(1 for h in hosts if h.get("security_count"))
    title = (f"Update-Bericht: {len(rows)} von {pl_count(len(hosts), 'Host|Hosts')} mit Updates, {sec_hosts} mit Sicherheitsupdates"
             if rows else f"Update-Bericht: alle {pl_count(len(hosts), 'Host|Hosts')} aktuell")
    return title, "\n    ".join(rows[:100]) + ("\n    …" if len(rows) > 100 else "")


def run_schedule(db: Database, sched: dict, settings, now: float | None = None, notifier=None,
                 force: bool = False) -> int:
    from . import signing
    from .api import select_hosts, validate_job
    now = now or time.time()
    jtype = sched["job_type"]
    raw = json.loads(sched["params_json"] or "{}")
    try:
        params = raw if jtype in SERVER_ACTIONS else validate_job(jtype, raw)
        release = signing.releases(settings) if sched["target"] == "agent_outdated" else None
        hosts = select_hosts(db, sched["target"], (sched.get("group_name") if sched["target"] == "group"
                                                   else sched["profile"]) or None, release, sched.get("role") or "")
    except ValueError as e:
        db.execute("UPDATE schedules SET last_run = ?, last_result = ? WHERE id = ?", (int(now), f"Fehler: {e}",
                                                                                      sched["id"]))
        return 0
    if jtype == "backup_report":
        from . import backupreport
        result = backupreport.send_monthly(db, sched, notifier, now, force)
        db.execute("UPDATE schedules SET last_run = ?, last_result = ? WHERE id = ?", (int(now), result, sched["id"]))
        return 0
    if jtype == "patch_report":
        from .export import send_monthly
        result = send_monthly(db, sched, hosts, notifier, now, force)
        db.execute("UPDATE schedules SET last_run = ?, last_result = ? WHERE id = ?", (int(now), result, sched["id"]))
        return 0
    if jtype == "update_report":
        report = update_report(db, hosts, bool(params.get("always")))
        if report is None:
            result = "nichts zu berichten – alle Hosts aktuell"
        elif notifier is None or not notifier.emit("update_report", *report):
            result = "Bericht nicht versendet – Benachrichtigungen (E-Mail/Slack) nicht eingerichtet oder abgeschaltet"
        else:
            result = "Bericht versendet: " + report[0]
        db.execute("UPDATE schedules SET last_run = ?, last_result = ? WHERE id = ?", (int(now), result, sched["id"]))
        return 0
    if jtype in UPDATE_JOB_TYPES and updates_locked_globally(db):
        db.execute("UPDATE schedules SET last_run = ?, last_result = ? WHERE id = ?",
                   (int(now), "übersprungen – automatische Updates sind global gesperrt", sched["id"]))
        return 0
    waves = json.loads(sched.get("waves_json") or "[]")
    if waves:
        from . import rollouts
        rid = rollouts.start(db, f"{sched['name']} {datetime.fromtimestamp(now, timezone(db)):%d.%m.%Y}", jtype, params,
                             hosts, waves, f"Zeitplan: {sched['name']}", sched["id"],
                             checks=json.loads(sched.get("checks_json") or "null"))
        result = f"Rollout #{rid} gestartet ({pl_count(len(hosts), 'Host|Hosts')}, {pl_count(len(waves), 'Welle|Wellen')})"
        db.execute("UPDATE schedules SET last_run = ?, last_result = ? WHERE id = ?", (int(now), result, sched["id"]))
        db.audit("zeitplan", "schedule.run", f"{sched['name']}: {result}")
        return 0
    from .api import job_fits_host
    skipped = [h for h in hosts if update_lock_reason(h, jtype)]
    other_os = [h for h in hosts if not job_fits_host(h, jtype)]
    hosts = [h for h in hosts if not update_lock_reason(h, jtype) and job_fits_host(h, jtype)]
    for h in hosts:
        db.create_job(h["id"], jtype, params, created_by=f"Zeitplan: {sched['name']}")
    result = f"{pl_count(len(hosts), 'Job|Jobs')} angelegt" + ((", 1 gesperrter Host übersprungen" if len(skipped) == 1 else f", {len(skipped)} gesperrte Hosts übersprungen") if skipped else "") \
        + (f", {pl_count(len(other_os), 'Host|Hosts')} mit anderem Betriebssystem ausgelassen" if other_os else "")
    db.execute("UPDATE schedules SET last_run = ?, last_result = ? WHERE id = ?", (int(now), result, sched["id"]))
    db.audit("zeitplan", "schedule.run", f"{sched['name']}: {result}")
    return len(hosts)


def tick(db: Database, settings, now: float | None = None, notifier=None) -> int:
    now = now or time.time()
    n = 0
    for sched in db.query("SELECT * FROM schedules WHERE enabled = 1"):
        try:
            if due(sched, db, now):
                n += run_schedule(db, sched, settings, now, notifier)
        except ValueError as e:   # kaputter Datensatz darf die anderen nicht aufhalten
            log.warning("Zeitplan %s: %s", sched["name"], e)
    return n


# --------------------------------------------------------------------------
# Validierung der Formulare
# --------------------------------------------------------------------------

def clean_schedule(form: dict, db: Database | None = None) -> dict:
    name = (form.get("name") or "").strip()[:100]
    if not name:
        raise ValueError("Name fehlt")
    jtype = form.get("job_type") or ""
    if jtype not in JOB_TYPES and jtype not in SERVER_ACTIONS:
        raise ValueError("Unbekannte Aktion")
    target = form.get("target") or ""
    if target not in TARGETS:
        raise ValueError("Unbekannte Hostauswahl")
    role = form.get("role") or ""
    if role not in ("", "server", "client"):
        raise ValueError("Rolle: server, client oder leer")
    if target == "profile" and not form.get("profile"):
        raise ValueError("Profil wählen")
    from . import groups as groups_mod
    known = {g["name"] for g in groups_mod.list_groups(db)} if db else set()
    if target == "group" and form.get("group_name") not in known:
        raise ValueError("Gruppe wählen")
    waves = []
    if (form.get("waves") or "").strip():
        if jtype in SERVER_ACTIONS:
            raise ValueError("Wellen gibt es nur für Jobs auf Hosts")
        from .rollouts import parse_waves
        waves = parse_waves(form.get("waves") or "", known)
    days = ",".join(str(d) for d in parse_days(form.get("days") or []))
    h, m = parse_time(form.get("time") or "")
    from .api import validate_job
    if jtype in SERVER_ACTIONS:
        params = {"always": bool(form.get("always"))}
    else:
        picks = form.getlist("pkg_pick") if hasattr(form, "getlist") else (form.get("pkg_pick") or [])
        params = validate_job(jtype, {"packages": (" ".join(picks) or form.get("packages") or ""
                                                   if jtype == "install" else form.get("packages") or ""),
                                      "security_only": bool(form.get("security_only")),
                                      # zurückgestellte Updates: gestaffelte (Ubuntu) gleich mitnehmen
                                      "include_phased": bool(form.get("include_phased")) or target == "held",
                                      "delay_minutes": form.get("delay_minutes") or 1,
                                      "enabled": form.get("enabled") or ""}, db)
    checks = None
    if waves:
        from .verify import from_form
        checks = from_form(form)
    return {"name": name, "job_type": jtype, "params_json": json.dumps(params), "target": target, "role": role,
            "profile": form.get("profile") or "" if target == "profile" else "", "days": days,
            "time": f"{h:02d}:{m:02d}", "group_name": form.get("group_name") or "" if target == "group" else "",
            "waves_json": json.dumps(waves) if waves else "", "checks_json": json.dumps(checks) if checks else ""}


def clean_window(form: dict) -> dict:
    name = (form.get("name") or "").strip()[:100]
    if not name:
        raise ValueError("Name fehlt")
    days = ",".join(str(d) for d in parse_days(form.get("days") or []))
    h, m = parse_time(form.get("start") or "")
    try:
        duration = int(float(str(form.get("duration_hours") or "0").replace(",", ".")) * 60)
    except ValueError:
        raise ValueError("Dauer in Stunden angeben")
    if not 15 <= duration <= 24 * 60:
        raise ValueError("Dauer zwischen 0,25 und 24 Stunden")
    types = [t for t in form.get("job_types") or [] if t in GATEABLE]
    if not types:
        raise ValueError("Mindestens eine Jobart wählen")
    return {"name": name, "profile": form.get("profile") or "", "days": days, "start": f"{h:02d}:{m:02d}",
            "duration": duration, "job_types": ",".join(types)}


# --------------------------------------------------------------------------
# Speichern (Weboberfläche und REST-API)
# --------------------------------------------------------------------------

def check_schedule_scope(db: Database, username: str, s: dict) -> None:
    """Eingeschränkte Benutzer: Zeitpläne nur für eigene Gruppen (Zeitpläne laufen später ohne Benutzer)."""
    from .permissions import user_groups
    mine = user_groups(db, username)
    if mine and (s["target"] != "group" or s["group_name"] not in mine or
                 any(w["group"] not in mine for w in json.loads(s["waves_json"] or "[]"))):
        raise ValueError(f"Du darfst Zeitpläne nur für deine Gruppen anlegen ({', '.join(mine)}); "
                         "Hosts: „aus Gruppe“ wählen")


def save_schedule(db: Database, s: dict, username: str, sid: int | None = None) -> int:
    """Geprüften Zeitplan (aus clean_schedule) anlegen oder ändern; liefert die ID."""
    cols = ("name", "job_type", "params_json", "target", "profile", "days", "time", "group_name", "waves_json",
            "checks_json", "role")
    if sid:
        db.execute(f"UPDATE schedules SET {', '.join(c + ' = ?' for c in cols)} WHERE id = ?",
                   tuple(s[c] for c in cols) + (sid,))
        return sid
    from .db import now
    cur = db.execute("INSERT INTO schedules(name, job_type, params_json, target, profile, days, time, created_by, "
                     "created_at, group_name, waves_json, checks_json, role) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                     (s["name"], s["job_type"], s["params_json"], s["target"], s["profile"], s["days"], s["time"],
                      username, now(), s["group_name"], s["waves_json"], s["checks_json"], s.get("role") or ""))
    return int(cur.lastrowid)


def save_window(db: Database, w: dict, username: str, wid: int | None = None) -> int:
    """Geprüftes Wartungsfenster (aus clean_window) anlegen oder ändern; liefert die ID."""
    if wid:
        db.execute("UPDATE maintenance_windows SET name = ?, profile = ?, days = ?, start = ?, duration = ?, "
                   "job_types = ? WHERE id = ?",
                   (w["name"], w["profile"], w["days"], w["start"], w["duration"], w["job_types"], wid))
        return wid
    from .db import now
    cur = db.execute("INSERT INTO maintenance_windows(name, profile, days, start, duration, job_types, created_by, "
                     "created_at) VALUES(?, ?, ?, ?, ?, ?, ?, ?)",
                     (w["name"], w["profile"], w["days"], w["start"], w["duration"], w["job_types"], username,
                      now()))
    return int(cur.lastrowid)


def set_timezone(db: Database, name: str) -> str:
    """Zeitzone für Zeitpläne/Wartungsfenster setzen (ValueError bei unbekanntem Namen)."""
    name = (name or "").strip()
    try:
        ZoneInfo(name)
    except (ZoneInfoNotFoundError, ValueError):
        raise ValueError(f"Unbekannte Zeitzone: {name}") from None
    db.set_setting("timezone", name)
    from .usertz import set_server_zone
    set_server_zone(ZoneInfo(name))
    return name


def autoupdate_overview(hosts: list[dict]) -> dict:
    """Hosts nach Zustand der automatischen OS-Updates (unattended-upgrades/dnf-automatic)."""
    return {"on": [h for h in hosts if h.get("autoupdate_enabled") == 1],
            "off": [h for h in hosts if h.get("autoupdate_enabled") == 0],
            "unknown": [h for h in hosts if h.get("autoupdate_enabled") is None]}


def set_os_autoupdate(db: Database, username: str, enabled: bool) -> list[dict]:
    """Automatische OS-Updates auf allen (erlaubten) apt/dnf- und Windows-Hosts ein-/ausschalten (Windows: Richtlinie
    „nur melden“ statt „automatisch installieren“); liefert die betroffenen Hosts."""
    from .permissions import allowed_hosts
    want = 1 if enabled else 0
    hosts = [h for h in allowed_hosts(db, username, db.list_hosts())
             if h.get("pkg_manager") in ("apt", "dnf", "windows", "macos") and h.get("autoupdate_enabled") != want]
    for h in hosts:
        db.create_job(h["id"], "autoupdate_set", {"enabled": bool(want)}, created_by=username, immediate=True)
    return hosts


# --------------------------------------------------------------------------
# Hintergrund-Thread
# --------------------------------------------------------------------------

class Scheduler:
    """Prüft alle 30 s fällige Zeitpläne; weitere periodische Aufgaben (z. B. Backup) hängen sich an."""

    def __init__(self, db: Database, settings, interval: int = 30, notifier=None):
        self.db = db
        self.settings = settings
        self.notifier = notifier
        self.interval = interval
        self.tasks: list = []     # weitere Funktionen fn(now)
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None

    def start(self) -> None:
        self._thread = threading.Thread(target=self._loop, name="scheduler", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()

    def run_once(self, now: float | None = None) -> None:
        now = now or time.time()
        try:
            tick(self.db, self.settings, now, self.notifier)
        except Exception:  # noqa: BLE001 - Thread darf nicht sterben
            log.exception("Zeitpläne")
        for fn in self.tasks:
            try:
                fn(now)
            except Exception:  # noqa: BLE001
                log.exception("Periodische Aufgabe %s", getattr(fn, "__name__", fn))

    def _loop(self) -> None:
        while not self._stop.wait(self.interval):
            if standby.active():
                self.run_once()
