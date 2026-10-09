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

from .db import JOB_TYPES, Database

log = logging.getLogger("syschecker.scheduler")

WEEKDAYS = ["Mo", "Di", "Mi", "Do", "Fr", "Sa", "So"]
DEFAULT_TZ = "Europe/Berlin"
# Jobarten, die ein Wartungsfenster zurückhalten kann
GATEABLE = ("reboot", "upgrade", "full_upgrade", "install", "remove", "autoremove", "compose_update",
            "container_restart", "container_stop", "network_apply", "agent_update", "user_ensure")
TARGETS = {"all": "alle Hosts", "security": "mit Sicherheitsupdates", "updates": "mit Updates",
           "reboot": "mit ausstehendem Neustart", "profile": "mit Profil", "agent_outdated": "mit veraltetem Agent"}
CATCH_UP = 6 * 3600   # verpasste Termine (Server war aus) werden bis zu 6 h nachgeholt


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


def deliver_filter(db: Database, host: dict, now: float | None = None):
    """Für Database.claim_jobs: hält Jobs außerhalb ihres Wartungsfensters zurück."""
    def deliver(job: dict) -> bool:
        return bool(job.get("immediate")) or hold(db, host, job["type"], now) is None
    return deliver


def annotate_jobs(db: Database, jobs: list[dict]) -> list[dict]:
    """Wartende Jobs mit dem Beginn ihres Wartungsfensters versehen (für die Anzeige)."""
    hosts: dict = {}
    for j in jobs:
        if j.get("status") != "pending" or j.get("immediate"):
            continue
        host = hosts.setdefault(j["host_id"], db.get_host(j["host_id"]) or {})
        when = hold(db, host, j["type"])
        if when:
            j["held_until"] = f"{WEEKDAYS[when.weekday()]} {when:%d.%m. %H:%M}"
    return jobs


# --------------------------------------------------------------------------
# Zeitpläne
# --------------------------------------------------------------------------

def next_run(sched: dict, db: Database, now: float | None = None) -> datetime | None:
    if not sched["enabled"]:
        return None
    local = datetime.fromtimestamp(now or time.time(), timezone(db))
    return next((t for t in _occurrences(sched["days"], sched["time"], local, back=0) if t > local), None)


def due(sched: dict, db: Database, now: float) -> datetime | None:
    """Letzter fälliger Termin, der noch nicht ausgeführt wurde (höchstens CATCH_UP alt)."""
    local = datetime.fromtimestamp(now, timezone(db))
    past = [t for t in _occurrences(sched["days"], sched["time"], local, forward=0) if t <= local]
    if not past:
        return None
    last = past[-1]
    ts = last.timestamp()
    if now - ts > CATCH_UP or ts <= max(sched["last_run"] or 0, sched["created_at"]):
        return None
    return last


def run_schedule(db: Database, sched: dict, settings, now: float | None = None) -> int:
    from . import signing
    from .api import select_hosts, validate_job
    now = now or time.time()
    try:
        params = validate_job(sched["job_type"], json.loads(sched["params_json"] or "{}"))
        release = signing.agent_release(settings) if sched["target"] == "agent_outdated" else None
        hosts = select_hosts(db, sched["target"], sched["profile"] or None, release)
    except ValueError as e:
        db.execute("UPDATE schedules SET last_run = ?, last_result = ? WHERE id = ?", (int(now), f"Fehler: {e}",
                                                                                      sched["id"]))
        return 0
    for h in hosts:
        db.create_job(h["id"], sched["job_type"], params, created_by=f"Zeitplan: {sched['name']}")
    result = f"{len(hosts)} Job(s) angelegt"
    db.execute("UPDATE schedules SET last_run = ?, last_result = ? WHERE id = ?", (int(now), result, sched["id"]))
    db.audit("zeitplan", "schedule.run", f"{sched['name']}: {result}")
    return len(hosts)


def tick(db: Database, settings, now: float | None = None) -> int:
    now = now or time.time()
    n = 0
    for sched in db.query("SELECT * FROM schedules WHERE enabled = 1"):
        try:
            if due(sched, db, now):
                n += run_schedule(db, sched, settings, now)
        except ValueError as e:   # kaputter Datensatz darf die anderen nicht aufhalten
            log.warning("Zeitplan %s: %s", sched["name"], e)
    return n


# --------------------------------------------------------------------------
# Validierung der Formulare
# --------------------------------------------------------------------------

def clean_schedule(form: dict) -> dict:
    name = (form.get("name") or "").strip()[:100]
    if not name:
        raise ValueError("Name fehlt")
    jtype = form.get("job_type") or ""
    if jtype not in JOB_TYPES:
        raise ValueError("Unbekannte Aktion")
    target = form.get("target") or ""
    if target not in TARGETS:
        raise ValueError("Unbekannte Hostauswahl")
    if target == "profile" and not form.get("profile"):
        raise ValueError("Profil wählen")
    days = ",".join(str(d) for d in parse_days(form.get("days") or []))
    h, m = parse_time(form.get("time") or "")
    from .api import validate_job
    params = validate_job(jtype, {"packages": form.get("packages") or "",
                                  "security_only": bool(form.get("security_only")),
                                  "delay_minutes": form.get("delay_minutes") or 1})
    return {"name": name, "job_type": jtype, "params_json": json.dumps(params), "target": target,
            "profile": form.get("profile") or "" if target == "profile" else "", "days": days,
            "time": f"{h:02d}:{m:02d}"}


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
# Hintergrund-Thread
# --------------------------------------------------------------------------

class Scheduler:
    """Prüft alle 30 s fällige Zeitpläne; weitere periodische Aufgaben (z. B. Backup) hängen sich an."""

    def __init__(self, db: Database, settings, interval: int = 30):
        self.db = db
        self.settings = settings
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
            tick(self.db, self.settings, now)
        except Exception:  # noqa: BLE001 - Thread darf nicht sterben
            log.exception("Zeitpläne")
        for fn in self.tasks:
            try:
                fn(now)
            except Exception:  # noqa: BLE001
                log.exception("Periodische Aufgabe %s", getattr(fn, "__name__", fn))

    def _loop(self) -> None:
        while not self._stop.wait(self.interval):
            self.run_once()
