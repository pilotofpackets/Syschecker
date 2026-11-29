"""Rollouts: Jobs (Updates, Neustart, Agent-Update …) in Wellen statt auf allen Hosts gleichzeitig.

Ein Rollout hat eine Hostauswahl (wie Zeitpläne, z. B. „mit Sicherheitsupdates“) und Wellen:

    Testgruppe     | 0  | alle      -> sofort, alle Hosts der Gruppe gleichzeitig
    Reverse-Proxys | 24 | 1         -> 24 h nach Welle 1, immer nur ein Host, nächster erst wenn er fertig
                                       (bei Neustart: wieder online) ist
    *              | 24 | 5         -> der Rest, je 5 gleichzeitig

Jeder Host kommt nur in der ersten Welle vor, deren Gruppe ihn enthält; ``*`` = alle übrigen. Schlägt ein Job
fehl (oder kommt ein neu gestarteter Host nicht wieder), hält der Rollout an – nachfolgende Wellen laufen nicht.
Ein Admin/Operator kann ihn danach fortsetzen (Fehler übergehen) oder abbrechen.
"""

from __future__ import annotations

import json
import logging

from . import usertz, verify
from .db import JOB_TYPES, Database, now
from .plural import count as pl_count

log = logging.getLogger("syschecker.rollouts")

REST = "*"
REBOOT_TIMEOUT = 30 * 60          # so lange darf ein Host nach dem Neustart brauchen
VERIFY_TIMEOUT = 30 * 60          # so lange darf die Funktionsprüfung (inkl. Abholen durch den Agent) dauern
MAX_WAVES = 10
# Jobarten, die als Rollout laufen können
ROLLOUT_JOBS = ("upgrade", "full_upgrade", "install", "remove", "autoremove", "reboot", "update_cache",
                "agent_update", "image_prune")
STATES = {"running": "läuft", "waiting": "wartet auf nächste Welle", "paused": "angehalten (Fehler)",
          "done": "fertig", "cancelled": "abgebrochen"}

notifier = None                   # wird in main.py gesetzt


# --------------------------------------------------------------------------
# Wellen-Definition
# --------------------------------------------------------------------------

def parse_waves(text: str, known_groups: set) -> list[dict]:
    """„Gruppe | Wartezeit in h | gleichzeitig (Zahl oder alle)“ je Zeile."""
    waves = []
    for n, line in enumerate((text or "").splitlines(), 1):
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        parts = [p.strip() for p in line.split("|")]
        parts += [""] * (3 - len(parts))
        group, delay, batch = parts[:3]
        if group != REST and group not in known_groups:
            raise ValueError(f"Welle {n}: Gruppe „{group}“ gibt es nicht (oder * für alle übrigen)")
        try:
            delay_h = float((delay or "0").replace(",", "."))
            size = 0 if batch.lower() in ("", "alle", "all", "0") else int(batch)
        except ValueError:
            raise ValueError(f"Welle {n}: Wartezeit (Stunden) und Anzahl gleichzeitig als Zahl angeben")
        if not 0 <= delay_h <= 24 * 30 or size < 0:
            raise ValueError(f"Welle {n}: Wartezeit 0–720 h, gleichzeitig ≥ 0")
        waves.append({"group": group, "delay_hours": delay_h, "batch": size})
    if len(waves) > MAX_WAVES:
        raise ValueError(f"Höchstens {MAX_WAVES} Wellen")
    return waves


def format_waves(waves: list[dict]) -> str:
    return "\n".join(f"{w['group']} | {w['delay_hours']:g} | {w['batch'] or 'alle'}" for w in waves or [])


# --------------------------------------------------------------------------
# Anlegen
# --------------------------------------------------------------------------

def start(db: Database, name: str, jtype: str, params: dict, hosts: list[dict], waves: list[dict], who: str,
          schedule_id: int | None = None, checks: dict | None = None) -> int:
    """Rollout anlegen; Hosts werden den Wellen zugeteilt (erste passende Welle gewinnt)."""
    from . import groups
    if jtype not in JOB_TYPES:
        raise ValueError("Unbekannte Jobart")
    from .api import job_fits_host
    other_os = [h["hostname"] for h in hosts if not job_fits_host(h, jtype)]
    hosts = [h for h in hosts if job_fits_host(h, jtype)]      # z. B. „Pakete entfernen“ nicht auf Windows
    if not hosts:
        raise ValueError("Keine passenden Hosts" + (f" (anderes Betriebssystem: {', '.join(other_os[:5])})"
                                                    if other_os else ""))
    remaining = {h["id"]: h for h in hosts}
    plan = []
    for i, w in enumerate(waves):
        if w["group"] == REST:
            ids = list(remaining)
        else:
            g = groups.get_group(db, w["group"])
            member = {h["id"] for h in groups.members(db, g)} if g else set()
            ids = [hid for hid in remaining if hid in member]
        ids.sort(key=lambda hid: (remaining[hid].get("hostname") or "").lower())
        for hid in ids:
            remaining.pop(hid)
        plan.append(ids)
    ts = now()
    cur = db.execute("INSERT INTO rollouts(name, job_type, params_json, waves_json, state, current_wave, created_at, "
                     "created_by, schedule_id, log, wave_done_at, checks_json) "
                     "VALUES(?, ?, ?, ?, 'running', 0, ?, ?, ?, '', NULL, ?)",
                     (name, jtype, json.dumps(params), json.dumps(waves), ts, who, schedule_id,
                      json.dumps(checks) if checks else ""))
    rid = int(cur.lastrowid)
    for wave, ids in enumerate(plan):
        for pos, hid in enumerate(ids):
            db.execute("INSERT INTO rollout_hosts(rollout_id, wave, pos, host_id, status) VALUES(?, ?, ?, ?, 'waiting')",
                       (rid, wave, pos, hid))
    left = f", {pl_count(len(remaining), 'Host|Hosts')} in keiner Welle (nicht berücksichtigt)" if remaining else ""
    _log(db, rid, f"gestartet von {who}: {pl_count(sum(len(p) for p in plan), 'Host|Hosts')} in {pl_count(len(plan), 'Welle|Wellen')}{left}")
    if other_os:
        _log(db, rid, f"ausgelassen (Job passt nicht zum Betriebssystem): {', '.join(other_os[:20])}")
    return rid


def create(db: Database, settings, who: str, form) -> tuple[int, dict]:
    """Rollout aus Formular-/API-Feldern prüfen, anlegen und die erste Welle starten.

    Felder: job_type, packages, security_only, delay_minutes, target, group_name/profile, waves (Text),
    checks/verify_auto/verify_wait (Funktionsprüfung), name. Hosts werden auf die Gruppen-Rechte von ``who``
    beschränkt. ValueError bei ungültiger Eingabe. Liefert (ID, Zusammenfassung)."""
    from . import groups, signing
    from .api import select_hosts, validate_job
    from .permissions import allowed_hosts
    jtype = form.get("job_type") or ""
    if jtype not in ROLLOUT_JOBS:
        raise ValueError("Diese Aktion geht nicht als Rollout")
    params = validate_job(jtype, {"packages": form.get("packages") or "",
                                  "security_only": bool(form.get("security_only")),
                                  "delay_minutes": form.get("delay_minutes") or 1}, db)
    target = form.get("target") or "all"
    release = signing.releases(settings) if target == "agent_outdated" else None
    hosts = select_hosts(db, target, (form.get("group_name") if target == "group" else form.get("profile"))
                         or None, release, str(form.get("role") or ""))
    hosts = allowed_hosts(db, who, hosts)
    waves = parse_waves(str(form.get("waves") or ""), {g["name"] for g in groups.list_groups(db)})
    if not waves:
        raise ValueError("Mindestens eine Welle angeben")
    if not hosts:
        raise ValueError("Keine Hosts in der Auswahl")
    checks = verify.from_form(form)
    name = str(form.get("name") or "").strip()[:100] or JOB_TYPES[jtype]
    rid = start(db, name, jtype, params, hosts, waves, who, checks=checks)
    advance(db, rid)
    return rid, {"name": name, "hosts": len(hosts), "waves": len(waves)}


def _log(db: Database, rid: int, text: str) -> None:
    db.execute("UPDATE rollouts SET log = log || ? WHERE id = ?",
               (usertz.stamp(with_date=True) + text + "\n", rid))


# --------------------------------------------------------------------------
# Fortschritt (läuft im Scheduler alle 30 s)
# --------------------------------------------------------------------------

def _host_done(db: Database, rh: dict, job: dict, jtype: str) -> str | None:
    """'success' | 'failed' | None (noch nicht fertig) für einen Host mit Job."""
    if job is None:
        return "failed"
    if job["status"] in ("pending", "running"):
        return None
    if job["status"] != "success":
        return "failed"
    if jtype != "reboot":
        return "success"
    # Neustart: erst fertig, wenn der Host nach dem Job neu gebootet hat und sich wieder meldet
    host = db.get_host(rh["host_id"]) or {}
    boot = (host.get("facts") or {}).get("boot_time") or 0
    if boot and boot > (job["started_at"] or 0) and (host.get("last_seen") or 0) > boot:
        return "success"
    if now() - (job["finished_at"] or now()) > REBOOT_TIMEOUT:
        return "failed"
    return None


def _verify_done(db: Database, rh: dict) -> tuple[str | None, str | None]:
    job = db.get_job(rh["verify_job_id"]) if rh.get("verify_job_id") else None
    if job is None:
        return "failed", "Funktionsprüfung fehlt"
    if job["status"] in ("pending", "running"):
        if now() - (job["created_at"] or now()) > VERIFY_TIMEOUT:
            db.cancel_job(job["id"])
            return "failed", "Funktionsprüfung kam nicht zurück (Agent erreichbar?)"
        return None, None
    if job["status"] == "success":
        return "success", None
    bad = [ln.strip() for ln in (job.get("output") or "").splitlines() if ln.startswith("FEHLER")]
    return "failed", "Funktionsprüfung fehlgeschlagen: " + ("; ".join(bad[:3]) or f"Job #{job['id']}")


def advance(db: Database, rid: int) -> None:
    from .scheduling import update_lock_reason
    r = db.one("SELECT * FROM rollouts WHERE id = ?", (rid,))
    if not r or r["state"] in ("done", "cancelled", "paused"):
        return
    waves = json.loads(r["waves_json"])
    params = json.loads(r["params_json"])
    wave = r["current_wave"]
    if wave >= len(waves):
        db.execute("UPDATE rollouts SET state = 'done', finished_at = ? WHERE id = ?", (now(), rid))
        _log(db, rid, "fertig")
        _notify("rollout_done", f"Rollout „{r['name']}“ fertig", r)
        return
    if r["state"] == "waiting":
        delay = waves[wave]["delay_hours"] * 3600
        if now() - (r["wave_done_at"] or 0) < delay:
            return
        db.execute("UPDATE rollouts SET state = 'running' WHERE id = ?", (rid,))
        _log(db, rid, f"Welle {wave + 1} ({waves[wave]['group']}) startet")
    hosts = db.query("SELECT * FROM rollout_hosts WHERE rollout_id = ? AND wave = ? ORDER BY pos", (rid, wave))
    # laufende prüfen
    for rh in [h for h in hosts if h["status"] in ("running", "verifying")]:
        job = db.get_job(rh["job_id"]) if rh["job_id"] else None
        if rh["status"] == "verifying":
            result, why = _verify_done(db, rh)
            if result is None:
                continue
        else:
            result, why = _host_done(db, rh, job, r["job_type"]), None
            if result == "success" and rh.get("verify_params"):
                # Job erledigt (bei Neustart: wieder online) -> jetzt Funktionsprüfung
                vid = db.create_job(rh["host_id"], "verify", json.loads(rh["verify_params"]),
                                    created_by=f"Rollout: {r['name']}", immediate=True)
                db.execute("UPDATE rollout_hosts SET status = 'verifying', verify_job_id = ? "
                           "WHERE rollout_id = ? AND host_id = ?", (vid, rid, rh["host_id"]))
                rh["status"] = "verifying"
                continue
        if result:
            db.execute("UPDATE rollout_hosts SET status = ?, finished_at = ?, note = ? WHERE rollout_id = ? "
                       "AND host_id = ?", (result, now(), (why or "")[:300], rid, rh["host_id"]))
            rh["status"] = result
            if result == "failed":
                host = db.get_host(rh["host_id"]) or {}
                why = why or ("kam nach dem Neustart nicht wieder" if job and job["status"] == "success" else
                              f"Job #{rh['job_id']} fehlgeschlagen")
                db.execute("UPDATE rollouts SET state = 'paused' WHERE id = ?", (rid,))
                _log(db, rid, f"angehalten: {host.get('hostname', rh['host_id'])} {why}")
                _notify("rollout_failed", f"Rollout „{r['name']}“ angehalten: {host.get('hostname')} {why}", r)
                return
    running = sum(1 for h in hosts if h["status"] in ("running", "verifying"))
    waiting = [h for h in hosts if h["status"] == "waiting"]
    if not waiting and not running:
        db.execute("UPDATE rollouts SET current_wave = ?, state = 'waiting', wave_done_at = ? WHERE id = ?",
                   (wave + 1, now(), rid))
        done = sum(1 for h in hosts if h["status"] == "success")
        _log(db, rid, f"Welle {wave + 1} fertig ({pl_count(done, 'Host|Hosts')})" +
             (f" – nächste in {waves[wave + 1]['delay_hours']:g} h" if wave + 1 < len(waves) else ""))
        if wave + 1 >= len(waves):
            advance(db, rid)
        return
    batch = waves[wave]["batch"] or len(hosts)
    for rh in waiting[:max(0, batch - running)]:
        host = db.get_host(rh["host_id"])
        if not host:
            db.execute("UPDATE rollout_hosts SET status = 'skipped' WHERE rollout_id = ? AND host_id = ?",
                       (rid, rh["host_id"]))
            continue
        reason = update_lock_reason(host, r["job_type"])
        if reason:
            db.execute("UPDATE rollout_hosts SET status = 'skipped', note = ? WHERE rollout_id = ? AND host_id = ?",
                       (reason[:200], rid, rh["host_id"]))
            _log(db, rid, f"{host['hostname']} übersprungen ({reason})")
            continue
        # Prüfung festlegen, solange der Host noch im Ausgangszustand ist (welche Dienste laufen gerade?)
        checks = json.loads(r.get("checks_json") or "null")
        vparams = verify.for_host(db, host["id"], checks) if checks else None
        jid = db.create_job(host["id"], r["job_type"], params, created_by=f"Rollout: {r['name']}")
        db.execute("UPDATE rollout_hosts SET status = 'running', job_id = ?, started_at = ?, verify_params = ? "
                   "WHERE rollout_id = ? AND host_id = ?",
                   (jid, now(), json.dumps(vparams) if vparams else "", rid, rh["host_id"]))


def _notify(kind: str, title: str, r: dict) -> None:
    if notifier:
        notifier.emit(kind, title, f"/rollouts/{r['id']}")


def advance_all(db: Database) -> None:
    for r in db.query("SELECT id FROM rollouts WHERE state IN ('running', 'waiting')"):
        try:
            advance(db, r["id"])
        except Exception:  # noqa: BLE001 – ein kaputter Rollout darf die anderen nicht aufhalten
            log.exception("Rollout %s", r["id"])


def scheduled_task(db: Database):
    def tick(now_ts: float) -> None:
        advance_all(db)
    return tick


# --------------------------------------------------------------------------
# Steuerung
# --------------------------------------------------------------------------

def resume(db: Database, rid: int, who: str) -> None:
    """Nach einem Fehler fortsetzen: fehlgeschlagene Hosts gelten als übergangen."""
    db.execute("UPDATE rollout_hosts SET status = 'skipped', note = 'Fehler übergangen' "
               "WHERE rollout_id = ? AND status = 'failed'", (rid,))
    db.execute("UPDATE rollouts SET state = 'running' WHERE id = ? AND state = 'paused'", (rid,))
    _log(db, rid, f"fortgesetzt von {who} (Fehler übergangen)")
    advance(db, rid)


def cancel(db: Database, rid: int, who: str) -> None:
    for rh in db.query("SELECT job_id, verify_job_id FROM rollout_hosts WHERE rollout_id = ? "
                       "AND status IN ('running', 'verifying')", (rid,)):
        for jid in (rh["job_id"], rh["verify_job_id"]):
            if jid:
                db.cancel_job(jid)
    db.execute("UPDATE rollout_hosts SET status = 'cancelled' WHERE rollout_id = ? AND status IN "
               "('waiting', 'running', 'verifying')", (rid,))
    db.execute("UPDATE rollouts SET state = 'cancelled', finished_at = ? WHERE id = ?", (now(), rid))
    _log(db, rid, f"abgebrochen von {who}")


def get(db: Database, rid: int) -> dict | None:
    r = db.one("SELECT * FROM rollouts WHERE id = ?", (rid,))
    if not r:
        return None
    r["waves"] = json.loads(r["waves_json"])
    r["params"] = json.loads(r["params_json"])
    r["checks"] = json.loads(r.get("checks_json") or "null")
    r["hosts"] = db.query("SELECT rh.*, h.hostname FROM rollout_hosts rh LEFT JOIN hosts h ON h.id = rh.host_id "
                          "WHERE rh.rollout_id = ? ORDER BY rh.wave, rh.pos", (rid,))
    return r


def list_rollouts(db: Database, limit: int = 100) -> list[dict]:
    rows = db.query("SELECT r.*, (SELECT COUNT(*) FROM rollout_hosts WHERE rollout_id = r.id) AS total, "
                    "(SELECT COUNT(*) FROM rollout_hosts WHERE rollout_id = r.id AND status IN ('success', 'skipped'))"
                    " AS done FROM rollouts r ORDER BY r.id DESC LIMIT ?", (limit,))
    for r in rows:
        r["waves"] = json.loads(r["waves_json"])
    return rows

