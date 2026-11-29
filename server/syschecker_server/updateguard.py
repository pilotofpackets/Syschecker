"""Geprüftes Update für Docker-Compose- und Git-Projekte: Snapshot → Update → Funktionsprüfung → aufräumen.

Ablauf je Update-Job (``compose_update``, ``git_pull``):

1. **Snapshot** – ist der Host eine Proxmox-VM, legt syschecker vor dem Ausliefern des Jobs einen eigenen Snapshot
   ``sc-guard-JJJJMMTT-HHMMSS`` an (nie mit anderen Updates geteilt). Gleichzeitig wird festgehalten, was danach
   wieder laufen muss: die Dienste, die gerade laufen und beim Booten starten, bei Compose die laufenden Container
   des Projekts, bei Git-Projekten zusätzlich die dort eingetragenen Prüfungen (Dienst, Port, URL, Container).
2. **Update** – der Job läuft wie gewohnt.
3. **Funktionsprüfung** – danach (auch wenn das Update selbst fehlschlug) prüft der Agent alles aus Schritt 1
   (Job ``verify``, wiederholt bis zur Wartezeit).
4. **Bestanden** → Snapshot löschen. **Nicht bestanden** → Snapshot zurückspielen (VM wieder starten, wenn sie lief),
   noch einmal prüfen und melden („update_rolled_back“). Ein Git-Stand, der zurückgespielt wurde, wird danach nicht
   automatisch erneut gezogen (Knopf „Trotzdem aktualisieren“ bzw. ein neuer Stand hebt das auf).

Ohne Proxmox-VM (oder bei abgeschaltetem Snapshot) wird nur geprüft und ein Fehler gemeldet – zurückspielen geht dann
nicht. Achtung: Beim Zurückspielen geht alles verloren, was die VM seit dem Snapshot geschrieben hat (meist nur die
Minuten von Update und Prüfung – bei Datenbanken aber auch deren neue Einträge).
"""

from __future__ import annotations

import json
import logging
import threading
import time

from . import proxmox, runlock, usertz, verify
from .db import JOB_TYPES, Database, now
from .plural import count as pl_count

log = logging.getLogger("syschecker.updateguard")

GUARD_TYPES = ("compose_update", "git_pull")
SNAP_PREFIX = "sc-guard-"
VERIFY_GRACE = 15 * 60          # so lange über die Wartezeit hinaus auf das Ergebnis der Prüfung warten
STATES = {"snapshot": "Snapshot wird erstellt", "update": "Update läuft", "verify": "Funktionsprüfung läuft",
          "rollback": "Snapshot wird zurückgespielt", "recheck": "Prüfung nach dem Zurückspielen",
          "ok": "Update geprüft – in Ordnung", "rolled_back": "Zurückgespielt", "failed": "Prüfung fehlgeschlagen",
          "cancelled": "abgebrochen"}
STATE_COLOR = {"ok": "ok", "rolled_back": "warn", "failed": "crit", "cancelled": "muted"}
notifier = None                 # wird in main.py gesetzt
server_url = ""                 # öffentliche Adresse von syschecker (main.py) – erkennt den eigenen Server
_busy = runlock.Guard("guard-snapshot", ttl=1800)       # Job-IDs, für die gerade ein Snapshot entsteht
_working = runlock.Guard("guard-working", ttl=1800)     # Einträge, bei denen gerade zurückgespielt bzw. aufgeräumt wird


def config(db: Database) -> dict:
    from .safety import config as safety_config
    return safety_config(db)


def get(db: Database, gid: int) -> dict | None:
    row = db.one("SELECT g.*, h.hostname FROM update_guards g LEFT JOIN hosts h ON h.id = g.host_id WHERE g.id = ?",
                 (gid,))
    return _decorate(row) if row else None


def for_job(db: Database, job_id: int) -> dict | None:
    row = db.one("SELECT g.*, h.hostname FROM update_guards g LEFT JOIN hosts h ON h.id = g.host_id "
                 "WHERE g.job_id = ? OR g.verify_job_id = ? OR g.recheck_job_id = ?", (job_id, job_id, job_id))
    return _decorate(row) if row else None


def recent(db: Database, host_id: str | None = None, limit: int = 50) -> list[dict]:
    sql = "SELECT g.*, h.hostname FROM update_guards g LEFT JOIN hosts h ON h.id = g.host_id"
    args: tuple = ()
    if host_id:
        sql += " WHERE g.host_id = ?"
        args = (host_id,)
    return [_decorate(r) for r in db.query(sql + " ORDER BY g.id DESC LIMIT ?", (*args, limit))]


def _decorate(r: dict) -> dict:
    r["checks"] = json.loads(r.pop("checks_json") or "{}")
    r["detail"] = json.loads(r.pop("detail_json") or "{}")
    r["state_label"] = STATES.get(r["state"], r["state"])
    r["color"] = STATE_COLOR.get(r["state"], "")
    r["log"] = usertz.log_text(r.get("log"), r.get("created_at"))      # nur Anzeige; geschrieben wird per SQL
    return r


def _log(db: Database, gid: int, text: str) -> None:
    db.execute("UPDATE update_guards SET log = substr(log || ?, -8000) WHERE id = ?",
               (usertz.stamp() + text + "\n", gid))


def _set(db: Database, gid: int, **fields) -> None:
    if fields.get("state") in ("ok", "rolled_back", "failed", "cancelled"):
        fields.setdefault("finished_at", now())
    db.execute(f"UPDATE update_guards SET {', '.join(f'{k} = ?' for k in fields)} WHERE id = ?",
               (*fields.values(), gid))


# --------------------------------------------------------------------------
# Was geprüft wird
# --------------------------------------------------------------------------

def _git_project(db: Database, host_id: str, params: dict) -> dict | None:
    return db.one("SELECT * FROM git_projects WHERE host_id = ? AND path = ?", (host_id, params.get("path")))


def _params(job: dict) -> dict:
    """Job-Parameter – beim Ausliefern (claim_jobs) stehen sie noch als JSON-Text im Job."""
    if isinstance(job.get("params"), dict):
        return job["params"]
    try:
        return json.loads(job.get("params_json") or "{}") or {}
    except ValueError:
        return {}


def label(db: Database, host_id: str, job: dict) -> str:
    params = _params(job)
    if job["type"] == "compose_update":
        return f"Compose-Projekt {params.get('project', '')}"
    p = _git_project(db, host_id, params)
    return f"Git-Projekt {p['name'] if p else params.get('path', '')}"


def checks_for(db: Database, host_id: str, job: dict, wait: int) -> dict:
    """Prüfungen festlegen, solange der Host noch im Ausgangszustand ist."""
    params = _params(job)
    out = {"services": verify.running_services(db, host_id), "ports": [], "urls": [], "containers": []}
    if job["type"] == "compose_update":
        out["containers"] = [r["name"] for r in db.query(
            "SELECT name FROM containers WHERE host_id = ? AND compose_project = ? AND state = 'running' "
            "ORDER BY name", (host_id, params.get("project")))]
    else:
        p = _git_project(db, host_id, params)
        if p and (p.get("checks") or "").strip():
            extra = verify.parse(p["checks"])
            for key in ("services", "ports", "urls", "containers"):
                out[key] = list(dict.fromkeys(out[key] + extra.get(key, [])))
    out = verify.clean({**out, "wait_seconds": wait})
    out.setdefault("containers", [])
    return out


# --------------------------------------------------------------------------
# 1. Snapshot (beim Ausliefern des Jobs, aufgerufen von safety.gate)
# --------------------------------------------------------------------------

def gate(db: Database, host: dict, job: dict) -> bool:
    """False hält den Update-Job zurück, bis der Snapshot fertig ist."""
    cfg = config(db)
    if not cfg.get("guard", True):
        return True
    state = job.get("pre_snapshot") or ""
    if state.startswith(("guard:", "failed:")):
        return True
    if not _busy.add(db, job["id"]):
        return False
    old = db.one("SELECT id, state FROM update_guards WHERE job_id = ?", (job["id"],))
    if old and not (state == "pending" and old["state"] == "snapshot"):
        _busy.discard(db, job["id"])
        return state != "pending"
    if old:                           # Snapshot wurde unterbrochen (Server-Neustart): von vorn
        db.execute("DELETE FROM update_guards WHERE id = ?", (old["id"],))
    try:
        from . import vms
        vm = vms.vm_for_host(db, host["id"]) if cfg.get("snapshot", True) else None
        if vm and vm.get("template"):
            vm = None
        own = bool(vm) and is_server_host(db, host)
        if own:
            vm = None
        wait = int(cfg.get("guard_wait") or verify.DEFAULT_WAIT)
        checks = checks_for(db, host["id"], job, wait)
        gid = int(db.execute(
            "INSERT INTO update_guards(job_id, host_id, job_type, label, cluster_id, vmid, was_running, state, "
            "checks_json, detail_json, created_at) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (job["id"], host["id"], job["type"], label(db, host["id"], job), vm["cluster_id"] if vm else None,
             vm["vmid"] if vm else None, 0 if vm and vm.get("status") == "stopped" else 1,
             "snapshot" if vm else "update", json.dumps(checks), json.dumps({"own_server": own} if own else {}),
             now())).lastrowid)
        n = sum(len(checks.get(k) or []) for k in ("services", "ports", "urls", "containers"))
        _log(db, gid, f"Funktionsprüfung festgelegt: {pl_count(n, 'Prüfung|Prüfungen')}" + (
            f" (Container: {', '.join(checks['containers'])})" if checks.get("containers") else ""))
        if not vm:
            _log(db, gid, "Server von syschecker selbst: kein Snapshot und kein Zurückspielen (syschecker würde sich "
                          "selbst zurücksetzen) – es wird nur geprüft und gemeldet" if own else
                 "Keine Proxmox-VM (oder Snapshot abgeschaltet): es wird nur geprüft – zurückspielen ist nicht möglich")
            db.execute("UPDATE jobs SET pre_snapshot = 'guard:' WHERE id = ?", (job["id"],))
            _busy.discard(db, job["id"])
            return True
        db.execute("UPDATE jobs SET pre_snapshot = 'pending' WHERE id = ?", (job["id"],))
    except Exception:
        _busy.discard(db, job["id"])
        raise
    threading.Thread(target=_snapshot, args=(db, gid, dict(job), dict(host), vm, cfg),
                     name=f"guard-snapshot-{job['id']}", daemon=True).start()
    return False


def is_server_host(db: Database, host: dict) -> bool:
    """Ist das der Server, auf dem syschecker selbst läuft? Dort kein Snapshot und kein Zurückspielen: syschecker
    würde sich mitten im Vorgang selbst (samt Datenbank) zurücksetzen und das Update danach erneut anstoßen.
    Erkannt an der öffentlichen Adresse (IP oder Name) und – ohne Docker – an der machine-id."""
    import ipaddress
    import urllib.parse
    from .notify import load_config
    urls = [server_url, (load_config(db) or {}).get("public_url") or ""]
    names = {(urllib.parse.urlsplit(u).hostname or "").lower() for u in urls if u}
    names.discard("")
    ips = {r["address"] for r in db.query("SELECT address FROM ip_addresses WHERE host_id = ?", (host["id"],))}
    hostname = (host.get("hostname") or "").lower()
    for n in names:
        try:
            ipaddress.ip_address(n)
            if n in ips:
                return True
        except ValueError:
            if hostname and n.split(".")[0] == hostname.split(".")[0]:
                return True
    try:
        with open("/etc/machine-id") as f:
            mid = f.read().strip()
        row = db.one("SELECT machine_id FROM hosts WHERE id = ?", (host["id"],)) or {}
        if mid and mid == (row.get("machine_id") or ""):
            return True
    except OSError:
        pass
    return False


def snapshot_name(ts: float | None = None) -> str:
    return SNAP_PREFIX + time.strftime("%Y%m%d-%H%M%S", time.localtime(ts or time.time()))


def _client(db: Database, vm_or_guard: dict):
    cluster = proxmox.get_cluster(db, vm_or_guard["cluster_id"])
    if not cluster:
        raise proxmox.ProxmoxError("Proxmox-Umgebung der VM existiert nicht mehr")
    return proxmox.ProxmoxClient(cluster, timeout=60)


def _vm(db: Database, g: dict) -> dict:
    from . import vms
    vm = vms.get_vm(db, g["cluster_id"], g["vmid"])
    if not vm:
        raise proxmox.ProxmoxError(f"VM {g['vmid']} nicht mehr gefunden")
    return vm


def _snapshot(db: Database, gid: int, job: dict, host: dict, vm: dict, cfg: dict) -> None:
    from . import safety
    jtype = JOB_TYPES.get(job["type"], job["type"])
    try:
        client = _client(db, vm)
        proxmox.locate(db, vm, client)
        lock = safety.vm_lock(client, vm)
        if lock:                          # Backup o. Ä. läuft: später von vorn (neuer Eintrag, neuer Snapshot)
            _log(db, gid, f"VM gesperrt ({safety.lock_text(lock)}) – Update wartet, neuer Versuch in 2 min")
            db.execute("DELETE FROM update_guards WHERE id = ?", (gid,))
            safety.mark_waiting(db, job, lock)
            return
        name = snapshot_name()
        upid = client.snapshot_create(vm["node"], vm["vmid"], name,
                                      f"syschecker: vor {jtype} (Job #{job['id']}) – wird nach bestandener "
                                      f"Funktionsprüfung gelöscht", vm["kind"])
        client.wait_task(vm["node"], upid, timeout=15 * 60)
        _set(db, gid, snapshot=name, state="update")
        db.execute("UPDATE jobs SET pre_snapshot = ?, pre_snapshot_at = ? WHERE id = ?", (f"guard:{name}", now(), job["id"]))
        _log(db, gid, f"Snapshot {name} von VM {vm['vmid']} angelegt – Update wird ausgeliefert")
    except (proxmox.ProxmoxError, OSError) as e:
        msg = str(e)[:300]
        if safety.lock_from_error(msg):
            db.execute("DELETE FROM update_guards WHERE id = ?", (gid,))
            safety.mark_waiting(db, job, safety.lock_from_error(msg))
            return
        if cfg.get("on_error") == "continue":
            _set(db, gid, state="update")
            _log(db, gid, f"Snapshot fehlgeschlagen ({msg}) – Update läuft trotzdem, ohne Rückfallebene")
            db.execute("UPDATE jobs SET pre_snapshot = ? WHERE id = ?", (f"failed:{msg}", job["id"]))
        else:
            _set(db, gid, state="cancelled", message=f"Snapshot fehlgeschlagen – Update nicht ausgeführt: {msg}")
            db.execute("UPDATE jobs SET status = 'failed', pre_snapshot = ?, finished_at = ?, output = ? "
                       "WHERE id = ? AND status = 'pending'",
                       (f"failed:{msg}", now(), f"Snapshot vor dem Update fehlgeschlagen – das Update wurde NICHT "
                                                f"ausgeführt.\n\n{msg}", job["id"]))
        if notifier:
            notifier.emit("job_failed", f"{host.get('hostname')}: Snapshot vor {jtype} fehlgeschlagen", msg, host=host)
    finally:
        _busy.discard(db, job["id"])


# --------------------------------------------------------------------------
# 2.–4. Fortschritt (nach jedem Job-Ergebnis und im Scheduler alle 30 s)
# --------------------------------------------------------------------------

def advance(db: Database, gid: int) -> None:
    g = get(db, gid)
    if not g or _working.has(db, g["id"]):
        return
    if g["state"] == "update":
        job = db.get_job(g["job_id"])
        if not job:
            _set(db, gid, state="cancelled", message="Update-Job gelöscht")
            _cleanup_snapshot(db, g)
            return
        if job["status"] in ("pending", "running", "draft"):
            return
        if job["status"] == "cancelled" and not job.get("started_at"):
            _set(db, gid, state="cancelled", message="Update abgebrochen, bevor es lief")
            _log(db, gid, "Update abgebrochen – Snapshot wird gelöscht")
            _cleanup_snapshot(db, g)
            return
        _log(db, gid, f"Update {'erfolgreich' if job['status'] == 'success' else 'fehlgeschlagen'} – starte "
                      f"Funktionsprüfung")
        detail = dict(g["detail"], job_status=job["status"])
        if job["type"] == "git_pull":
            from .gitprojects import parse_status
            st = parse_status(job.get("output") or "") or {}
            detail["head"] = (st.get("head") or {}).get("sha", "")
        vid = db.create_job(g["host_id"], "verify", g["checks"], created_by=f"Geprüftes Update #{gid}",
                            immediate=True)
        _set(db, gid, state="verify", verify_job_id=vid, detail_json=json.dumps(detail))
    elif g["state"] in ("verify", "recheck"):
        key = "verify_job_id" if g["state"] == "verify" else "recheck_job_id"
        vjob = db.get_job(g[key]) if g.get(key) else None
        ok, why = _verify_result(db, g, vjob)
        if ok is None:
            return
        if g["state"] == "recheck":
            msg = g["message"] + (" Nach dem Zurückspielen läuft wieder alles." if ok else
                                  f" Auch nach dem Zurückspielen nicht in Ordnung: {why}")
            _set(db, gid, state="rolled_back", message=msg)
            _log(db, gid, "Prüfung nach dem Zurückspielen: " + ("bestanden" if ok else f"nicht bestanden – {why}"))
            _notify(db, g, "update_rolled_back", msg)
            return
        if ok:
            _log(db, gid, "Funktionsprüfung bestanden")
            job_ok = g["detail"].get("job_status") == "success"
            _set(db, gid, state="ok", message="Funktionsprüfung bestanden" + (
                "" if job_ok else " (das Update selbst ist fehlgeschlagen, die Funktion ist aber gegeben)"))
            if g["job_type"] == "git_pull" and job_ok:
                job = db.get_job(g["job_id"]) or {}
                db.execute("UPDATE git_projects SET guard_block_sha = '' WHERE host_id = ? AND path = ?",
                           (g["host_id"], (job.get("params") or {}).get("path")))
            _cleanup_snapshot(db, g)
            return
        _failed(db, g, why)


def _verify_result(db: Database, g: dict, vjob: dict | None) -> tuple[bool | None, str]:
    if vjob is None:
        return False, "Funktionsprüfung fehlt"
    if vjob["status"] in ("pending", "running"):
        limit = int(g["checks"].get("wait_seconds") or 0) + VERIFY_GRACE
        if now() - (vjob["created_at"] or now()) > limit:
            db.cancel_job(vjob["id"])
            return False, "Funktionsprüfung kam nicht zurück (Agent nicht erreichbar?)"
        return None, ""
    if vjob["status"] == "success":
        return True, ""
    bad = [ln.replace("FEHLER", "", 1).strip() for ln in (vjob.get("output") or "").splitlines()
           if ln.startswith("FEHLER")]
    return False, "; ".join(bad[:4]) or (vjob.get("output") or "").strip()[-200:] or f"Job #{vjob['id']}"


def _failed(db: Database, g: dict, why: str) -> None:
    cfg = config(db)
    _log(db, g["id"], f"Funktionsprüfung nicht bestanden: {why}")
    if g["snapshot"] and cfg.get("guard_rollback", True):
        _working.add(db, g["id"])            # vor dem Zustand: der Scheduler hielte es sonst für unterbrochen
        _set(db, g["id"], state="rollback", message=f"{g['label']}: Funktionsprüfung nach dem Update nicht "
                                                    f"bestanden ({why}) – Snapshot {g['snapshot']} zurückgespielt.")
        threading.Thread(target=_rollback, args=(db, g["id"]), name=f"guard-rollback-{g['id']}", daemon=True).start()
        return
    reason = ("Server von syschecker selbst" if g["detail"].get("own_server") else
              "keine Proxmox-VM bzw. kein Snapshot" if not g["snapshot"] else
              "automatisches Zurückspielen ist abgeschaltet")
    msg = f"{g['label']}: Funktionsprüfung nach dem Update nicht bestanden ({why}). Nicht zurückgespielt ({reason})" + \
        (f" – Snapshot {g['snapshot']} bleibt zum Zurücksetzen von Hand." if g["snapshot"] else ".")
    _set(db, g["id"], state="failed", message=msg)
    _notify(db, g, "update_check_failed", msg)


def _rollback(db: Database, gid: int) -> None:
    g = get(db, gid)
    try:
        vm = _vm(db, g)
        client = _client(db, g)
        proxmox.locate(db, vm, client)
        _log(db, gid, f"Spiele Snapshot {g['snapshot']} zurück …")
        upid = client.snapshot_rollback(vm["node"], vm["vmid"], g["snapshot"], vm["kind"])
        client.wait_task(vm["node"], upid, timeout=1800)
        if g["was_running"]:
            status = (client.request("GET", f"/nodes/{vm['node']}/{vm['kind']}/{vm['vmid']}/status/current") or {}
                      ).get("status")
            if status != "running":
                _log(db, gid, "Starte die VM …")
                proxmox.start_vm(client, vm["node"], vm["vmid"], lambda m: _log(db, gid, m), vm["kind"])
        _log(db, gid, "Zurückgespielt – prüfe noch einmal")
        if g["job_type"] == "git_pull":
            _block_git(db, g)
        from . import vms
        vms.refresh_soon(db)
        rid = db.create_job(g["host_id"], "verify", g["checks"], created_by=f"Geprüftes Update #{gid} (nach dem "
                                                                           f"Zurückspielen)", immediate=True)
        _set(db, gid, state="recheck", recheck_job_id=rid)
    except (proxmox.ProxmoxError, OSError) as e:
        msg = f"{g['label']}: Funktionsprüfung nicht bestanden, Zurückspielen fehlgeschlagen: {e}"
        _log(db, gid, f"Zurückspielen fehlgeschlagen: {e}")
        _set(db, gid, state="failed", message=msg[:1000])
        _notify(db, g, "update_check_failed", msg)
    finally:
        _working.discard(db, gid)


def _block_git(db: Database, g: dict) -> None:
    """Zurückgespielter Git-Stand: nicht automatisch wieder ziehen (sonst Schleife: pull, Fehler, zurück, pull …)."""
    job = db.get_job(g["job_id"]) or {}
    p = _git_project(db, g["host_id"], job.get("params") or {})
    if not p:
        return
    sha = g["detail"].get("head") or (json.loads(p.get("status_json") or "{}").get("remote_head") or {}).get("sha", "")
    if sha:
        db.execute("UPDATE git_projects SET guard_block_sha = ? WHERE id = ?", (sha, p["id"]))
        _log(db, g["id"], f"Stand {sha[:10]} wird nicht automatisch erneut gezogen (erst ein neuerer Stand oder "
                          f"„Aktualisieren“ von Hand)")


def _cleanup_snapshot(db: Database, g: dict) -> None:
    if not g.get("snapshot"):
        return
    _working.add(db, g["id"])

    def go():
        try:
            vm = _vm(db, g)
            client = _client(db, g)
            proxmox.locate(db, vm, client)
            client.wait_task(vm["node"], client.snapshot_delete(vm["node"], vm["vmid"], g["snapshot"], vm["kind"]),
                             timeout=1800)
            _log(db, g["id"], f"Snapshot {g['snapshot']} gelöscht")
            from . import vms
            vms.refresh_soon(db)
        except (proxmox.ProxmoxError, OSError) as e:
            _log(db, g["id"], f"Snapshot {g['snapshot']} nicht gelöscht ({e}) – das Aufräumen alter Snapshots "
                              f"erledigt das später")
        finally:
            _working.discard(db, g["id"])
    threading.Thread(target=go, name=f"guard-cleanup-{g['id']}", daemon=True).start()


def _notify(db: Database, g: dict, kind: str, msg: str) -> None:
    if notifier:
        host = db.get_host(g["host_id"]) or {"hostname": g.get("hostname") or g["host_id"]}
        title = (f"{host.get('hostname')}: Update zurückgespielt – {g['label']}" if kind == "update_rolled_back" else
                 f"{host.get('hostname')}: Funktionsprüfung nach Update fehlgeschlagen – {g['label']}")
        notifier.emit(kind, title, msg, host=host)


def on_job_result(db: Database, job_id: int) -> None:
    """Nach jedem Job-Ergebnis: betroffenes geprüftes Update sofort weiterschalten (sonst im nächsten Takt)."""
    g = for_job(db, job_id)
    if g and g["state"] in ("update", "verify", "recheck"):
        advance(db, g["id"])


def advance_all(db: Database) -> None:
    # Zurückspielen unterbrochen (Server-Neustart mitten im Vorgang): melden statt ewig „läuft“
    for r in db.query("SELECT id FROM update_guards WHERE state = 'rollback'"):
        if not _working.has(db, r["id"]):
            g = get(db, r["id"])
            msg = (f"{g['label']}: Zurückspielen von {g['snapshot']} wurde unterbrochen – VM in Proxmox prüfen und "
                   f"den Snapshot bei Bedarf von Hand zurücksetzen")
            _set(db, r["id"], state="failed", message=msg)
            _notify(db, g, "update_check_failed", msg)
    for r in db.query("SELECT id FROM update_guards WHERE state IN ('update', 'verify', 'recheck')"):
        try:
            advance(db, r["id"])
        except Exception:  # noqa: BLE001 – ein kaputter Eintrag darf die anderen nicht aufhalten
            log.exception("Geprüftes Update %s", r["id"])


def scheduled_task(db: Database):
    last = {"t": 0.0}

    def tick(now_ts: float) -> None:
        if now_ts - last["t"] >= 30:
            last["t"] = now_ts
            advance_all(db)
    return tick
