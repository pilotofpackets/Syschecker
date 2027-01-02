"""REST-API: Funktionen auf Host-Ebene (Konten, Zeit, DNS, Netzwerkkarten, Fixes, Cron, Grundcheck, Betriebszustand,
Soll-Zustand), Profile, Inventar-Übersichten, PXE-Maschinen und Bauplan-Aktionen.

Dieselbe Logik wie in der Web-Oberfläche (hostactions, web_plans, web_inventory …); Fehler als 400/404/409/502.
"""

from __future__ import annotations

import json
import time
from typing import Any

from fastapi import APIRouter, Body, Depends, HTTPException, Request
from pydantic import BaseModel

from . import hostactions, i18n
from .api import DIAG_TOPICS, check_job_for_host, redact
from .db import Database
from .deps import api_role, api_user, get_db, get_settings
from .permissions import require_host, require_machine

router = APIRouter(prefix="/api/v1")

viewer = Depends(api_role("viewer"))


def _fail(e: Exception):
    """Fachlichen Fehler in eine HTTP-Antwort übersetzen."""
    from . import proxmox
    if isinstance(e, hostactions.ActionError):
        raise HTTPException(status_code=e.status, detail=str(e))
    if isinstance(e, proxmox.ProxmoxError):
        raise HTTPException(status_code=502, detail=f"Proxmox: {e}")
    raise HTTPException(status_code=400, detail=str(e))


def _host(db: Database, host_id: str, user: str | None = None, jtype: str | None = None) -> dict:
    """Host laden (404); mit user: Steuer-Recht prüfen (403); mit jtype: passt der Job zum Betriebssystem (400)."""
    host = db.get_host(host_id)
    if not host:
        raise HTTPException(status_code=404, detail="Host nicht gefunden")
    if user is not None:
        require_host(db, user, host_id)
    if jtype:
        try:
            check_job_for_host(host, jtype)
        except ValueError as e:
            raise HTTPException(status_code=400, detail=str(e))
    return host


def _mask(data, who: dict):
    return data if who["role"] == "admin" else redact(data)


def _hosts_brief(hosts: list[dict]) -> list[dict]:
    return [{"id": h["id"], "hostname": h["hostname"]} for h in hosts]


def _job_out(job_id: int, **extra) -> dict:
    return {"job_id": job_id, "job": f"/api/v1/jobs/{job_id}", **extra}


# --------------------------------------------------------------------------
# Konten: SSH-Passwort-Anmeldung, root
# --------------------------------------------------------------------------

class SshPasswordRequest(BaseModel):
    mode: str                        # all | none | users
    users: list[str] = []


@router.post("/hosts/{host_id}/ssh-password", tags=["hosts"])
def host_ssh_password(host_id: str, req: SshPasswordRequest, user: str = Depends(api_role("operator")),
                      db: Database = Depends(get_db)):
    """SSH-Anmeldung per Passwort ein-/ausschalten (für alle, keinen oder bestimmte Benutzer)."""
    host = _host(db, host_id, user, "ssh_password")
    try:
        job_id = hostactions.ssh_password(db, host, req.mode, req.users, user)
    except ValueError as e:
        _fail(e)
    return _job_out(job_id)


class RootRequest(BaseModel):
    ssh: str = "no"                  # no | key | password (wie im Formular)
    password: str = ""               # neues root-Passwort (mind. 8 Zeichen), leer = unverändert
    lock: bool = False               # Passwort sperren
    ssh_keys: list[str] = []


@router.post("/hosts/{host_id}/root", tags=["hosts"])
def host_root(host_id: str, req: RootRequest, user: str = Depends(api_role("operator")),
              db: Database = Depends(get_db)):
    """root-Konto: Passwort setzen/sperren, SSH-Anmeldung als root."""
    host = _host(db, host_id, user, "root_set")
    try:
        job_id = hostactions.set_root(db, host, req.ssh, req.password, req.lock, req.ssh_keys, user)
    except ValueError as e:
        _fail(e)
    return _job_out(job_id)


# --------------------------------------------------------------------------
# Diagnose (Logs auf Wunsch), Zeit/NTP, DNS
# --------------------------------------------------------------------------

@router.get("/diagnose-topics", tags=["hosts"], dependencies=[viewer])
def diagnose_topics():
    """Themen für POST /hosts/{id}/diagnose (Kennung -> Bezeichnung); "unit" braucht zusätzlich einen Dienstnamen
    (systemd-Unit bzw. Windows-Dienstname). Nur Linux: ssh, cloud-init; nur Windows: defender, rdp."""
    return i18n.labels(DIAG_TOPICS)


class DiagnoseRequest(BaseModel):
    topic: str
    unit: str = ""


@router.post("/hosts/{host_id}/diagnose", tags=["hosts"])
def host_diagnose(host_id: str, req: DiagnoseRequest, user: str = Depends(api_role("operator")),
                  db: Database = Depends(get_db)):
    """Log/Status zu einem Thema vom Agent holen. Die Ausgabe steht danach im Job (GET /jobs/{job_id}, Feld
    output) bzw. unter GET /hosts/{id}/diagnose."""
    host = _host(db, host_id, user, "diagnose")
    try:
        job_id = hostactions.diagnose(db, host, req.topic, req.unit, user)
    except ValueError as e:
        _fail(e)
    return _job_out(job_id)


@router.get("/hosts/{host_id}/diagnose", tags=["hosts"], dependencies=[viewer])
def host_diagnose_results(host_id: str, limit: int = 20, db: Database = Depends(get_db),
                          who: dict = Depends(api_user)):
    """Letzte Diagnose-Jobs des Hosts mit Status und Ausgabe (neueste zuerst)."""
    _host(db, host_id)
    rows = db.query("SELECT id, status, params_json, output, exit_code, created_by, created_at, started_at, "
                    "finished_at FROM jobs WHERE host_id = ? AND type = 'diagnose' ORDER BY id DESC LIMIT ?",
                    (host_id, max(1, min(limit, 200))))
    for r in rows:
        r["params"] = json.loads(r.pop("params_json") or "{}")
    return _mask(rows, who)


class TimeRequest(BaseModel):
    servers: list[str] | str = []    # NTP-Server; leer = nur Zeitzone
    timezone: str = ""


@router.post("/hosts/{host_id}/time", tags=["hosts"])
def host_time(host_id: str, req: TimeRequest, user: str = Depends(api_role("operator")),
              db: Database = Depends(get_db)):
    """NTP-Server und/oder Zeitzone setzen."""
    host = _host(db, host_id, user, "time_set")
    servers = req.servers if isinstance(req.servers, str) else " ".join(req.servers)
    try:
        job_id = hostactions.set_time(db, host, servers, req.timezone, user)
    except ValueError as e:
        _fail(e)
    return _job_out(job_id)


class DnsRequest(BaseModel):
    dns: list[str] | str = []        # leer = DHCP
    search: list[str] | str = []


@router.post("/hosts/{host_id}/dns", tags=["hosts"])
def host_dns(host_id: str, req: DnsRequest, user: str = Depends(api_role("operator")),
             db: Database = Depends(get_db)):
    """DNS-Server ändern: im Soll-Zustand (Bauplan) speichern und das Netzwerk mit Rückabwicklung anwenden.
    409, wenn der Host keinen passenden Soll-Zustand mit Netzwerk hat."""
    host = _host(db, host_id, user, "network_apply")
    try:
        job_id = hostactions.set_dns(db, host, req.dns, req.search, user)
    except ValueError as e:
        _fail(e)
    return _job_out(job_id)


# --------------------------------------------------------------------------
# Netzwerkkarten
# --------------------------------------------------------------------------

class NicAddress(BaseModel):
    mode: str = "dhcp"               # dhcp | static | off (IPv6 auch: auto)
    address: str = ""
    gateway: str = ""


class NicRequest(BaseModel):
    bridge: str = ""                 # Proxmox-Bridge (leer = Standard der Umgebung)
    vlan: int | str | None = None
    interface: str = ""              # Name im System (Pflicht ohne Proxmox-VM, z. B. eth1)
    ipv4: NicAddress = NicAddress()
    ipv6: NicAddress = NicAddress(mode="off")


@router.post("/hosts/{host_id}/nics", tags=["hosts"])
def host_nic_add(host_id: str, req: NicRequest, user: str = Depends(api_role("operator")),
                 db: Database = Depends(get_db)):
    """Netzwerkkarte nachträglich: bei Proxmox-VMs per Hotplug an die VM hängen, dann im System per Agent
    einrichten und im Bauplan vermerken."""
    host = _host(db, host_id, user, "nic_apply")
    raw = {"bridge": req.bridge, "vlan": None if req.vlan in (None, "") else str(req.vlan),
           "interface": req.interface, "mac": "", "ipv4": req.ipv4.model_dump(),
           "ipv6": {"mode": req.ipv6.mode, "address": req.ipv6.address}}
    try:
        job_id, note = hostactions.add_nic(db, host, raw, user)
    except ValueError as e:
        _fail(e)
    job = db.get_job(job_id)
    return _job_out(job_id, mac=job["params"].get("mac") or "", note=note)


class NicRemoveRequest(BaseModel):
    mac: str = ""
    interface: str = ""


@router.post("/hosts/{host_id}/nics/remove", tags=["hosts"])
def host_nic_remove(host_id: str, req: NicRemoveRequest, user: str = Depends(api_role("operator")),
                    db: Database = Depends(get_db)):
    """Zusatzkarte entfernen (MAC oder Name im System); bei Proxmox-VMs auch von der VM. Nie die Hauptkarte."""
    host = _host(db, host_id, user, "nic_remove")
    try:
        job_id, note = hostactions.remove_nic(db, host, req.mac, req.interface, user)
    except ValueError as e:
        _fail(e)
    return _job_out(job_id, note=note)


# --------------------------------------------------------------------------
# Auffälligkeiten und Fixes
# --------------------------------------------------------------------------

@router.get("/hosts/{host_id}/issues", tags=["hosts"], dependencies=[viewer])
def host_issues(host_id: str, db: Database = Depends(get_db), settings=Depends(get_settings)):
    """Auffälligkeiten (Profil-Drift, Betriebszustand …) und nicht erfüllte Grundcheck-Punkte, jeweils mit dem
    Fix-Schlüssel für POST /hosts/{id}/fix (null = kein automatischer Fix)."""
    from . import baseline, drift, fixes
    host = _host(db, host_id)
    issues = [dict(i, fix=fixes.for_issue(i)) for i in drift.host_issues(db, host, settings.offline_after,
                                                                           int(time.time()), include_acked=True)]
    checks = []
    if host.get("last_report"):
        checks = [{"check_id": c["id"], "title": c["title"], "status": c["status"], "detail": c["detail"],
                   "fix": fixes.for_check(db, host, c)}
                  for c in baseline.evaluate(db, host)["checks"]
                  if c["status"] in ("fail", "partial") and not c["excepted"]]
    return {"issues": issues, "baseline": checks}


@router.post("/hosts/{host_id}/issues/ack", tags=["hosts"])
def host_issue_ack(host_id: str, body: dict = Body(...), user: str = Depends(api_role("operator")),
                   db: Database = Depends(get_db)):
    """Auffälligkeit bestätigen: {"key": "<key aus GET …/issues>", "note": "Grund"}. Sie zählt dann nicht mehr
    (Zeilenfarbe, Kennzahlen, Abweichungen), bis sich die Meldung ändert (z. B. neue Version)."""
    from . import drift
    host = _host(db, host_id)
    require_host(db, user, host_id)
    key = str(body.get("key") or "").strip()
    if not key or ":" not in key:
        raise HTTPException(status_code=400, detail="key fehlt (aus GET /hosts/{id}/issues)")
    drift.ack_issue(db, host_id, key, str(body.get("note") or ""), user)
    db.audit(user, "issue.ack", f"{host['hostname']}: {key}")
    return {"ok": True}


@router.delete("/hosts/{host_id}/issues/ack", tags=["hosts"])
def host_issue_unack(host_id: str, key: str, user: str = Depends(api_role("operator")),
                     db: Database = Depends(get_db)):
    """Bestätigung zurücknehmen (?key=…) – die Auffälligkeit zählt wieder."""
    from . import drift
    host = _host(db, host_id)
    require_host(db, user, host_id)
    if not drift.unack_issue(db, host_id, key):
        raise HTTPException(status_code=404, detail="Nicht bestätigt")
    db.audit(user, "issue.unack", f"{host['hostname']}: {key}")
    return {"ok": True}


class FixRequest(BaseModel):
    key: str                         # z. B. firewall_on, reboot, security_updates, time, install:<paket>


@router.post("/hosts/{host_id}/fix", tags=["hosts"])
def host_fix(host_id: str, key: FixRequest, user: str = Depends(api_role("operator")),
             db: Database = Depends(get_db)):
    """Fix vorbereiten: passenden Job als Entwurf anlegen. Ausgeführt wird erst mit POST /jobs/{job_id}/run."""
    host = _host(db, host_id, user)
    try:
        from . import fixes
        jtype = fixes.build(db, host, key.key)[0]
        check_job_for_host(host, jtype)
        job_id, jtype, note = hostactions.fix_draft(db, host, key.key, user)
    except ValueError as e:
        _fail(e)
    return _job_out(job_id, type=jtype, note=note, status="draft", run=f"/api/v1/jobs/{job_id}/run")


# --------------------------------------------------------------------------
# Cronjobs und Timer
# --------------------------------------------------------------------------

@router.get("/hosts/{host_id}/cron", tags=["hosts"], dependencies=[viewer])
def host_cron(host_id: str, db: Database = Depends(get_db)):
    """Cronjobs und systemd-Timer des Hosts; cron_edit = Befehle dürfen geändert werden (agent.conf)."""
    host = _host(db, host_id)
    entries = db.query("SELECT * FROM host_cron WHERE host_id = ? ORDER BY kind, source, line", (host_id,))
    return {"cron_edit": bool(host.get("cron_edit")), "entries": entries}


@router.get("/cron", tags=["inventory"], dependencies=[viewer])
def cron_overview(q: str = "", show: str = "", db: Database = Depends(get_db)):
    """Cronjobs/Timer aller Hosts, gleiche Einträge zusammengefasst. show: "" (ohne Skripte) | all | off."""
    from .web_cron import cron_groups
    return [dict(g, hosts=[{"host_id": h["host_id"], "hostname": h["hostname"], "id": h["id"],
                            "enabled": h["enabled"]} for h in g["hosts"]]) for g in cron_groups(db, q, show)]


class CronRequest(BaseModel):
    action: str                      # disable | enable | schedule | command
    schedule: str = ""
    command: str = ""


@router.post("/hosts/{host_id}/cron/{entry_id}", tags=["hosts"])
def host_cron_change(host_id: str, entry_id: str, req: CronRequest, user: str = Depends(api_role("operator")),
                     db: Database = Depends(get_db)):
    """Cron-Eintrag/Timer deaktivieren, aktivieren, Zeitplan oder (falls freigegeben) Befehl ändern."""
    host = _host(db, host_id)
    entry = db.one("SELECT * FROM host_cron WHERE host_id = ? AND id = ?", (host_id, entry_id))
    if not entry:
        raise HTTPException(status_code=404, detail="Cron-Eintrag nicht gefunden")
    if req.action not in hostactions.CRON_ACTIONS:
        raise HTTPException(status_code=400, detail="action: " + " | ".join(hostactions.CRON_ACTIONS))
    _host(db, host_id, user, "cron_set")
    try:
        job_id = hostactions.cron_change(db, host, entry, req.action, req.schedule, req.command, user)
    except ValueError as e:
        _fail(e)
    return _job_out(job_id)


# --------------------------------------------------------------------------
# Sicherheits-Grundcheck
# --------------------------------------------------------------------------

@router.get("/baseline", tags=["baseline"], dependencies=[viewer])
def baseline_overview(group: str = "", db: Database = Depends(get_db)):
    """Grundcheck der Flotte (optional einer Hostgruppe): Punktzahl je Host, Verstöße je Prüfung, Ausnahmen."""
    from . import baseline
    from .web_baseline import baseline_overview as overview
    data = overview(db, group)
    return {"average": data["avg"], "hosts": data["rows"],
            "checks": [{"id": cid, "title": t, "weight": w, "enabled": cid not in data["off"],
                        "fail": data["stats"][cid]["fail"] or 0, "partial": data["stats"][cid]["partial"] or 0}
                       for cid, (t, w, _) in baseline.ALL_CHECKS.items()],
            "exceptions": data["exceptions"]}


@router.get("/hosts/{host_id}/baseline", tags=["baseline"], dependencies=[viewer])
def host_baseline(host_id: str, db: Database = Depends(get_db)):
    """Grundcheck eines Hosts: Punktzahl und Ergebnis je Prüfung (excepted = Begründung der Ausnahme)."""
    from . import baseline
    host = _host(db, host_id)
    if not host.get("last_report"):
        return {"score": None, "checks": []}
    return baseline.evaluate(db, host)


class BaselineExceptionRequest(BaseModel):
    check_id: str
    reason: str


def _baseline_check(db: Database, host_id: str, check_id: str, user: str) -> dict:
    from . import baseline
    host = _host(db, host_id)
    if check_id not in baseline.ALL_CHECKS:
        raise HTTPException(status_code=404, detail="Unbekannte Prüfung")
    require_host(db, user, host_id)
    return host


@router.post("/hosts/{host_id}/baseline/exceptions", tags=["baseline"])
def baseline_exception_add(host_id: str, req: BaselineExceptionRequest, user: str = Depends(api_role("operator")),
                           db: Database = Depends(get_db)):
    """Ausnahme für eine Prüfung eintragen (Begründung Pflicht) – zählt dann nicht mehr in die Punktzahl."""
    host = _baseline_check(db, host_id, req.check_id, user)
    try:
        result = hostactions.baseline_exception(db, host, req.check_id, req.reason, False, user)
    except ValueError as e:
        _fail(e)
    return {"score": result["score"]}


@router.delete("/hosts/{host_id}/baseline/exceptions/{check_id}", tags=["baseline"])
def baseline_exception_remove(host_id: str, check_id: str, user: str = Depends(api_role("operator")),
                              db: Database = Depends(get_db)):
    host = _baseline_check(db, host_id, check_id, user)
    result = hostactions.baseline_exception(db, host, check_id, "", True, user)
    return {"score": result["score"]}


# --------------------------------------------------------------------------
# Betriebszustand
# --------------------------------------------------------------------------

@router.get("/hosts/{host_id}/health", tags=["health"], dependencies=[viewer])
def host_health(host_id: str, db: Database = Depends(get_db)):
    """Betriebszustand eines Hosts: Meldungen (auch ignorierte, mit key für .../health/ignore) und
    Speicherplatz-Prognosen je Mountpoint."""
    from . import forecast, health
    _host(db, host_id)
    return {"issues": health.host_issues(db, host_id, include_ignored=True),
            "forecasts": forecast.for_host(db, host_id)}


class HealthIgnoreRequest(BaseModel):
    key: str
    ignored: bool = True


@router.post("/hosts/{host_id}/health/ignore", tags=["health"])
def host_health_ignore(host_id: str, req: HealthIgnoreRequest, user: str = Depends(api_role("operator")),
                       db: Database = Depends(get_db)):
    """Meldung auf diesem Host nicht mehr melden (ignored=true) bzw. wieder melden (false)."""
    from . import health
    _host(db, host_id, user)
    if not req.key.strip():
        raise HTTPException(status_code=400, detail="key fehlt")
    health.set_ignored(db, host_id, req.key[:300], req.ignored, user)
    db.audit(user, "health.ignore" if req.ignored else "health.unignore", f"{host_id} {req.key}")
    return {"ok": True, "ignored": req.ignored}


@router.get("/certs", tags=["health"], dependencies=[viewer])
def certs(q: str = "", db: Database = Depends(get_db)):
    """Zertifikate aller Hosts nach Ablaufdatum (days = verbleibende Tage); q filtert Name, Host, Aussteller."""
    from .web_health import fleet_certs
    return fleet_certs(db, q)


# --------------------------------------------------------------------------
# Soll-Zustand (Bauplan + Profil) vergleichen und anwenden
# --------------------------------------------------------------------------

@router.get("/hosts/{host_id}/desired", tags=["plans"], dependencies=[viewer])
def host_desired(host_id: str, db: Database = Depends(get_db), who: dict = Depends(api_user)):
    """Soll-Ist-Vergleich: Pakete, Benutzer, Netzwerk (ok/Probleme) und der zugehörige Bauplan."""
    from .web_plans import desired_context
    host = _host(db, host_id)
    ctx = desired_context(db, host)
    row = ctx["plan_row"]
    return _mask({"plan_id": row["id"] if row else None, "plan": row["plan"] if row else None,
                  "comparison": ctx["cmp"]}, who)


@router.post("/hosts/{host_id}/apply/{what}", tags=["plans"])
def host_apply(host_id: str, what: str, user: str = Depends(api_role("operator")), who: dict = Depends(api_user),
               db: Database = Depends(get_db)):
    """Soll-Zustand anwenden: what = packages (fehlende installieren) | users | service_access (nur Admins) |
    network."""
    from .web_plans import APPLY_WHAT, apply_desired
    jtype = {"packages": "install", "users": "user_ensure", "network": "network_apply",
             "service_access": "service_access"}.get(what)
    if what not in APPLY_WHAT or not jtype:
        raise HTTPException(status_code=404, detail="what: packages | users | service_access | network")
    if what == "service_access" and who["role"] != "admin":
        raise HTTPException(status_code=403, detail="Dienstzugänge dürfen nur Admins einrichten")
    host = _host(db, host_id, user, jtype)
    try:
        res = apply_desired(db, host, what, user)
    except ValueError as e:
        _fail(e)
    return {"message": res["message"], "job_ids": res["job_ids"]}


# --------------------------------------------------------------------------
# Dienstzugang: Konto, das per SSH genau einen Befehl ausführt (nur Admins)
# --------------------------------------------------------------------------

def _access(call, *args, **kw):
    try:
        return call(*args, **kw)
    except ValueError as e:
        _fail(e)


@router.get("/hosts/{host_id}/service-access", tags=["hosts"], dependencies=[viewer])
def service_access_list(host_id: str, db: Database = Depends(get_db)):
    """Dienstzugänge dieses Hosts mit Abweichungen. `supported` ist leer, wenn der Host sie anbietet, sonst steht dort
    der Grund; `scripts_allowed` = der Agent darf Skripte installieren (Standard; aus mit
    `allow_service_scripts = false` in der lokalen agent.conf)."""
    from . import serviceaccess
    host = _host(db, host_id)
    return {"items": serviceaccess.reported(host), "supported": serviceaccess.supported(host),
            "scripts_allowed": bool((host.get("facts") or {}).get("service_scripts"))}


@router.post("/hosts/{host_id}/service-access/check", tags=["hosts"])
def service_access_check(host_id: str, body: dict[str, Any] = Body(...), user: str = Depends(api_role("admin")),
                         db: Database = Depends(get_db)):
    """Angaben prüfen und Vorschau erstellen; ändert nichts auf dem Host. Felder: name, comment, ssh_keys (Liste), from
    (Liste erlaubter Absender, leer = jeder), path (direkt unter /usr/local/sbin oder /usr/local/bin), sudo,
    pass_original_command, sha256, script – dazu `packages`, die das Skript braucht. Ergebnis mit
    GET …/service-access/checks/{check}."""
    from . import serviceaccess
    host, raw = _host(db, host_id, user), dict(body)
    res = _access(serviceaccess.start_check, db, host, raw, user, raw.pop("packages", None))
    return _job_out(res["job_id"], check=res["check"])


@router.get("/hosts/{host_id}/service-access/checks/{check_id}", tags=["hosts"])
def service_access_result(host_id: str, check_id: int, user: str = Depends(api_role("admin")),
                          db: Database = Depends(get_db)):
    """Ergebnis einer Prüfung (gilt einen Tag). `state`: running, failed, blocked (so geht es nicht), waiting (Skript
    fehlt, `command` einmal als root ausführen), ready (anwendbar) oder applied. `result` enthält Konto, Schlüsselzeile,
    sudo-Regel, Skript mit Unterschied, Hinweise und was geändert würde."""
    from . import serviceaccess
    return _access(serviceaccess.get_check, db, _host(db, host_id), check_id)


class ServiceAccessRecheck(BaseModel):
    install: bool = False            # vorher die fehlenden Pakete installieren


@router.post("/hosts/{host_id}/service-access/checks/{check_id}/recheck", tags=["hosts"])
def service_access_recheck(host_id: str, check_id: int, req: ServiceAccessRecheck = Body(default=ServiceAccessRecheck()),
                           user: str = Depends(api_role("admin")), db: Database = Depends(get_db)):
    """Mit denselben Angaben neu prüfen; `install: true` installiert vorher die fehlenden Pakete der Vorlage."""
    from . import serviceaccess
    res = _access(serviceaccess.recheck, db, _host(db, host_id, user), check_id, user, req.install)
    return _job_out(res["job_id"], check=res["check"], install_job_id=res["install_job_id"])


@router.post("/hosts/{host_id}/service-access", tags=["hosts"])
def service_access_apply(host_id: str, body: dict[str, Any] = Body(...), user: str = Depends(api_role("admin")),
                         db: Database = Depends(get_db)):
    """Anlegen oder ändern: `{"check": 12}` wendet eine geprüfte Vorschau an, aber nur, wenn der Stand auf dem Host noch
    derselbe ist. Oder direkt die Felder wie bei …/check; dann wird nichts Fremdes ersetzt, sondern der Job schlägt mit
    Begründung fehl."""
    from . import serviceaccess
    host = _host(db, host_id, user)
    if set(body) == {"check"} and isinstance(body["check"], int):
        res = _access(serviceaccess.apply_check, db, host, body["check"], user)
    else:
        res = _access(serviceaccess.apply_direct, db, host, body, user)
    return _job_out(res["job_id"], check=res["check"])


@router.delete("/hosts/{host_id}/service-access/{name}", tags=["hosts"])
def service_access_remove(host_id: str, name: str, remove_script: bool = False, user: str = Depends(api_role("admin")),
                          db: Database = Depends(get_db)):
    """Dienstzugang entfernen: Schlüssel, sudo-Regel und Konto. Das Skript bleibt, außer mit `remove_script=true` (nur,
    wenn syschecker es installiert hat und es seitdem unverändert ist)."""
    from . import serviceaccess
    return _job_out(_access(serviceaccess.remove, db, _host(db, host_id, user), name, remove_script, user))


@router.post("/service-access/template", tags=["hosts"], dependencies=[Depends(api_role("admin"))])
def service_access_template(body: dict[str, Any] = Body(...)):
    """Vorlage prüfen (Format „syschecker-service-access“, Version 1, siehe docs/dienstzugang.md) und die Felder daraus
    zurückgeben: `spec`, `packages`, `files`. Speichert nichts; `files` zeigt syschecker nur an."""
    from . import serviceaccess
    return _access(serviceaccess.parse_template, body)


# --------------------------------------------------------------------------
# Inventar je Host
# --------------------------------------------------------------------------

@router.get("/hosts/{host_id}/services", tags=["inventory"], dependencies=[viewer])
def host_services(host_id: str, db: Database = Depends(get_db)):
    """Dienste des Hosts und Vergleich mit ähnlichen Hosts (gleiches Profil bzw. gleiche OS-Version)."""
    from .web_inventory import service_comparison
    host = _host(db, host_id)
    return {"services": db.query("SELECT * FROM services WHERE host_id = ? ORDER BY name", (host_id,)),
            "comparison": service_comparison(db, host)}


@router.get("/hosts/{host_id}/accounts", tags=["inventory"], dependencies=[viewer])
def host_accounts(host_id: str, db: Database = Depends(get_db), who: dict = Depends(api_user)):
    """Benutzerkonten mit SSH-Keys und der letzte Auftrag zur SSH-Passwort-Anmeldung."""
    from .web_inventory import host_inventory_context
    ctx = host_inventory_context(db, _host(db, host_id), "accounts")
    return _mask({"accounts": ctx["accounts"], "ssh_password_job": ctx["ssh_pw_job"]}, who)


@router.get("/hosts/{host_id}/network", tags=["inventory"], dependencies=[viewer])
def host_network(host_id: str, db: Database = Depends(get_db)):
    """Netzwerkkarten, IP-Adressen, offene Ports, SSH-Zugang und Zusatzkarten laut Bauplan."""
    from .web import host_nics, ssh_access
    host = _host(db, host_id)
    row = db.plan_for_host(host_id)
    return {"nics": host_nics(host), "ssh": ssh_access(db, host),
            "addresses": db.query("SELECT * FROM ip_addresses WHERE host_id = ? ORDER BY iface, family", (host_id,)),
            "ports": db.query("SELECT * FROM listening_ports WHERE host_id = ? ORDER BY loopback, port", (host_id,)),
            "dns_plan": row["plan"].get("network") if row else None,
            "extra_nics": (row["plan"].get("extra_nics") or []) if row else []}


@router.get("/hosts/{host_id}/software", tags=["inventory"], dependencies=[viewer])
def host_software(host_id: str, db: Database = Depends(get_db)):
    """Software nach Kategorie und nachträglich installierte Pakete (nicht aus der Grundinstallation)."""
    from .web_inventory import host_inventory_context
    ctx = host_inventory_context(db, _host(db, host_id), "software")
    return {"software": ctx["software"], "added": ctx["added"]}


@router.get("/hosts/{host_id}/files", tags=["inventory"], dependencies=[viewer])
def host_files(host_id: str, db: Database = Depends(get_db)):
    """Überwachte Konfigurationsdateien und ihre letzten Änderungen."""
    _host(db, host_id)
    return {"files": db.query("SELECT * FROM host_files WHERE host_id = ? ORDER BY path", (host_id,)),
            "changes": db.query("SELECT * FROM file_changes WHERE host_id = ? ORDER BY id DESC LIMIT 200",
                                (host_id,))}


@router.get("/hosts/{host_id}/vulns", tags=["inventory"], dependencies=[viewer])
def host_vulns(host_id: str, db: Database = Depends(get_db)):
    """Bekannte Sicherheitslücken der installierten Pakete (covered = Ökosystem wird abgeglichen)."""
    from . import vulns
    host = _host(db, host_id)
    return {"covered": vulns.covered(host), "hits": db.query(
        "SELECT v.*, a.summary, a.severity, a.cves FROM vuln_hits v JOIN vuln_advisories a ON a.id = v.advisory_id "
        "WHERE v.host_id = ? ORDER BY a.published DESC, v.package", (host_id,))}


@router.get("/hosts/{host_id}/history", tags=["inventory"], dependencies=[viewer])
def host_history(host_id: str, limit: int = 500, db: Database = Depends(get_db)):
    """Verlauf der Berichte (Updates, Pakete … je Zeitpunkt)."""
    _host(db, host_id)
    return db.query("SELECT * FROM report_history WHERE host_id = ? ORDER BY ts DESC LIMIT ?",
                    (host_id, max(1, min(limit, 5000))))


@router.get("/hosts/{host_id}/inventory-events", tags=["inventory"], dependencies=[viewer])
def host_inventory_events(host_id: str, limit: int = 1000, db: Database = Depends(get_db)):
    """Änderungen am Inventar (Dienste, Konten, Ports …); Paketänderungen: GET /hosts/{id}/events."""
    _host(db, host_id)
    return db.query("SELECT * FROM inventory_events WHERE host_id = ? ORDER BY id DESC LIMIT ?",
                    (host_id, max(1, min(limit, 5000))))


# --------------------------------------------------------------------------
# Inventar-Übersichten (alle Hosts)
# --------------------------------------------------------------------------

@router.get("/kernels", tags=["inventory"], dependencies=[viewer])
def kernels(db: Database = Depends(get_db)):
    """Kernel-Stände (Hosts je Kernel), ausstehende Kernel-Updates, Hosts mit ausstehendem Neustart."""
    from .web import kernel_overview
    data = kernel_overview(db)
    return {"kernels": [{"kernel": k, "hosts": _hosts_brief(hs)} for k, hs in data["by_kernel"]],
            "pending": data["pending"], "reboot_required": _hosts_brief(data["reboot_hosts"])}


@router.get("/accounts", tags=["inventory"], dependencies=[viewer])
def accounts(filter: str = "login", q: str = "", db: Database = Depends(get_db)):
    """Konten aller Hosts nach Name. filter: login | admin | human | keys | risky | all; dazu SSH-Keys mit Fundorten."""
    from .web_inventory import accounts_data
    data = accounts_data(db, filter, q)
    return {"accounts": [{"name": n, "hosts": rows} for n, rows in data["by_name"]],
            "host_total": data["host_total"],
            "ssh_keys": [dict(k, comments=sorted(k["comments"])) for k in data["keys"]]}


@router.get("/network", tags=["inventory"], dependencies=[viewer])
def network(q: str = "", show_virtual: bool = False, db: Database = Depends(get_db)):
    """IP-Adressen nach Subnetz (mit Doppelbelegungen), DNS-Server, Gateways, offene Ports, Firewalls. Mit
    angebundenem IPAM je Adresse ``ipam_name`` und ``ipam_state`` (ok, name = anderer Name, missing = fehlt im IPAM),
    je Subnetz ``ipam`` (Netz aus dem IPAM) und unter ``ipam`` die Netze mit Belegung und fehlenden Adressen."""
    from .web_inventory import network_data
    data = network_data(db, q, "1" if show_virtual else "")
    return {"subnets": data["subnets"], "duplicates": data["duplicates"],
            "dns": [{"dns": k, "hosts": _hosts_brief(hs)} for k, hs in data["dns_groups"]],
            "gateways": [{"gateway": k, "hosts": _hosts_brief(hs)} for k, hs in data["gateways"]],
            "nic_types": dict(data["nic_types"]), "ports": data["ports"], "firewalls": data["firewalls"],
            "ipam": data["ipam"]}


@router.get("/services/{name}", tags=["inventory"], dependencies=[viewer])
def service_hosts(name: str, db: Database = Depends(get_db)):
    """Ein Dienst auf allen Hosts (Status, aktiviert)."""
    rows = db.query("SELECT s.*, h.hostname FROM services s JOIN hosts h ON h.id = s.host_id WHERE s.name = ? "
                    "ORDER BY h.hostname", (name,))
    if not rows:
        raise HTTPException(status_code=404, detail="Dienst nicht gefunden")
    return rows


@router.get("/software", tags=["inventory"], dependencies=[viewer])
def software(category: str = "", db: Database = Depends(get_db)):
    """Software nach Kategorie auf allen Hosts (optional nur eine Kategorie)."""
    sql = ("SELECT s.host_id, h.hostname, s.category, s.name, s.version, s.source FROM host_software s "
           "JOIN hosts h ON h.id = s.host_id")
    rows = db.query(sql + (" WHERE s.category = ?" if category else "") + " ORDER BY s.category, s.name, h.hostname",
                    (category,) if category else ())
    return {"categories": db.query("SELECT * FROM categories ORDER BY sort_order, name"), "software": rows}


@router.get("/software/added", tags=["inventory"], dependencies=[viewer])
def software_added(q: str = "", db: Database = Depends(get_db)):
    """Nachträglich installierte Pakete (nicht aus der Grundinstallation) mit Anzahl Hosts."""
    return db.query(
        "SELECT p.name, COUNT(DISTINCT p.host_id) AS hosts, COUNT(DISTINCT p.version) AS versions, "
        "GROUP_CONCAT(DISTINCT h.hostname) AS hostnames FROM packages p JOIN hosts h ON h.id = p.host_id "
        "WHERE p.added = 1 AND p.name LIKE ? GROUP BY p.name ORDER BY hosts DESC, p.name LIMIT 2000", (f"%{q}%",))


@router.get("/software/categories", tags=["inventory"], dependencies=[viewer])
def categories_list(db: Database = Depends(get_db)):
    return db.query("SELECT * FROM categories ORDER BY sort_order, name")


class CategoryRequest(BaseModel):
    name: str
    patterns: str | list[str] = ""   # ein Muster je Zeile: paketname, paket-*, image:*nginx*
    description: str = ""
    sort_order: int = 100
    original: str = ""               # bisheriger Name beim Umbenennen


@router.post("/software/categories", tags=["inventory"])
def category_save(req: CategoryRequest, user: str = Depends(api_role("admin")), db: Database = Depends(get_db)):
    """Software-Kategorie anlegen oder ändern; alle Hosts werden neu zugeordnet."""
    patterns = req.patterns if isinstance(req.patterns, str) else "\n".join(req.patterns)
    try:
        name = hostactions.save_category(db, req.name, patterns, req.description, req.sort_order, req.original, user)
    except ValueError as e:
        _fail(e)
    return {"ok": True, "name": name}


@router.delete("/software/categories/{name}", tags=["inventory"])
def category_delete(name: str, user: str = Depends(api_role("admin")), db: Database = Depends(get_db)):
    if not db.one("SELECT 1 AS x FROM categories WHERE name = ?", (name,)):
        raise HTTPException(status_code=404, detail="Kategorie nicht gefunden")
    hostactions.delete_category(db, name, user)
    return {"ok": True}


# --------------------------------------------------------------------------
# Überwachte Dateien
# --------------------------------------------------------------------------

@router.get("/files", tags=["inventory"], dependencies=[viewer])
def files_overview(q: str = "", db: Database = Depends(get_db)):
    """Letzte Änderungen an überwachten Dateien (alle Hosts), Muster und Anzahl überwachter Dateien."""
    from .web_files import files_overview as overview
    return overview(db, q)


@router.get("/files/patterns", tags=["inventory"], dependencies=[viewer])
def files_patterns(db: Database = Depends(get_db)):
    """Muster der überwachten Dateien (custom = eigene Liste statt Standard)."""
    from . import filewatch
    own = filewatch.patterns(db)
    return {"patterns": list(own or filewatch.DEFAULT_PATTERNS), "custom": own is not None}


class PatternsRequest(BaseModel):
    patterns: list[str] | str


@router.put("/files/patterns", tags=["inventory"])
def files_patterns_save(req: PatternsRequest, user: str = Depends(api_role("admin")), db: Database = Depends(get_db)):
    """Eigene Musterliste speichern (gilt ab dem nächsten Bericht der Agents)."""
    from . import filewatch
    text = req.patterns if isinstance(req.patterns, str) else "\n".join(req.patterns)
    if not text.strip():
        raise HTTPException(status_code=400, detail="Keine Muster – zum Zurücksetzen DELETE /files/patterns")
    try:
        saved = filewatch.save_patterns(db, text)
    except ValueError as e:
        _fail(e)
    db.audit(user, "files.patterns", "Standardliste" if saved is None else f"{len(saved)} Muster")
    return {"patterns": saved, "custom": saved is not None}


@router.delete("/files/patterns", tags=["inventory"])
def files_patterns_reset(user: str = Depends(api_role("admin")), db: Database = Depends(get_db)):
    """Zurück zur Standardliste."""
    from . import filewatch
    filewatch.save_patterns(db, "")
    db.audit(user, "files.patterns", "Standardliste")
    return {"patterns": list(filewatch.DEFAULT_PATTERNS), "custom": False}


# --------------------------------------------------------------------------
# Mindestversionen, Profile
# --------------------------------------------------------------------------

@router.post("/min-versions/{rule_id}/upgrade", tags=["admin"])
def min_version_upgrade(rule_id: int, user: str = Depends(api_role("operator")), db: Database = Depends(get_db)):
    """Update-Jobs für alle betroffenen Hosts dieser Regel (nur Hosts, die der Benutzer steuern darf)."""
    if not db.one("SELECT id FROM min_versions WHERE id = ?", (rule_id,)):
        raise HTTPException(status_code=404, detail="Regel nicht gefunden")
    jobs = hostactions.min_version_upgrade(db, rule_id, user)
    return {"jobs": jobs, "count": len(jobs)}


def _profile(db: Database, name: str) -> dict:
    profile = db.get_profile(name)
    if not profile:
        raise HTTPException(status_code=404, detail="Profil nicht gefunden")
    return profile


@router.post("/profiles/{name}/apply-time", tags=["admin"])
def profile_apply_time(name: str, user: str = Depends(api_role("admin")), db: Database = Depends(get_db)):
    """NTP-Server und Zeitzone des Profils auf alle Hosts mit diesem Profil anwenden (Bauplan-NTP hat Vorrang)."""
    return {"hosts": hostactions.profile_apply_time(db, _profile(db, name), user)}


@router.post("/profiles/{name}/clear-password", tags=["admin"])
def profile_clear_password(name: str, user: str = Depends(api_role("admin")), db: Database = Depends(get_db)):
    """Passwort des Hauptbenutzers entfernen (Login nur noch per SSH-Key)."""
    hostactions.profile_clear_password(db, _profile(db, name), user)
    return {"ok": True}


# --------------------------------------------------------------------------
# PXE-Maschinen
# --------------------------------------------------------------------------

@router.get("/provisioning/machines", tags=["provisioning"])
def machines_list(user: str = Depends(api_role("operator")), db: Database = Depends(get_db)):
    """Bekannte Maschinen (MAC -> Hostname/Profil) für die PXE-Installation; reinstall = beim nächsten Boot."""
    return db.list_machines()


class MachineRequest(BaseModel):
    mac: str
    hostname: str
    profile: str = ""
    notes: str = ""


@router.post("/provisioning/machines", tags=["provisioning"])
def machine_save(req: MachineRequest, user: str = Depends(api_role("operator")), db: Database = Depends(get_db)):
    """Maschine anlegen oder ändern (gleiche MAC = ändern)."""
    if req.profile and not db.get_profile(req.profile):
        raise HTTPException(status_code=400, detail="Profil existiert nicht")
    require_machine(db, user, req.mac)
    try:
        hostname = hostactions.save_machine(db, req.mac, req.hostname, req.profile, req.notes)
    except ValueError as e:
        _fail(e)
    db.audit(user, "machine.save", f"{req.mac} {hostname}")
    return db.get_machine(req.mac)


def _machine(db: Database, mac: str) -> dict:
    m = db.get_machine(mac)
    if not m:
        raise HTTPException(status_code=404, detail="Maschine nicht gefunden")
    return m


class ReinstallRequest(BaseModel):
    enable: bool = True


@router.post("/provisioning/machines/{mac}/reinstall", tags=["provisioning"])
def machine_reinstall(mac: str, req: ReinstallRequest | None = None, user: str = Depends(api_role("operator")),
                      db: Database = Depends(get_db)):
    """Neuinstallation beim nächsten PXE-Boot vormerken (enable=false: aufheben)."""
    m = _machine(db, mac)
    enable = True if req is None else req.enable
    require_machine(db, user, mac)
    db.set_machine_reinstall(mac, enable)
    db.audit(user, "machine.reinstall" if enable else "machine.reinstall_off", f"{m['mac']} {m['hostname']}")
    return db.get_machine(mac)


@router.delete("/provisioning/machines/{mac}", tags=["provisioning"])
def machine_delete(mac: str, user: str = Depends(api_role("operator")), db: Database = Depends(get_db)):
    m = _machine(db, mac)
    require_machine(db, user, mac)
    db.delete_machine(mac)
    db.audit(user, "machine.delete", f"{m['mac']} {m['hostname']}")
    return {"ok": True}


# --------------------------------------------------------------------------
# Bauplan-Aktionen
# --------------------------------------------------------------------------

class RebuildRequest(BaseModel):
    confirm_name: str = ""           # Pflicht, wenn die VM läuft, der Agent aber nie kam (VM wird gelöscht)
    backup: bool = False             # in diesem Fall vorher ein Backup


def _plan_state(db: Database, plan_id: int, msg: str) -> dict:
    row = db.get_plan(plan_id)
    out: dict[str, Any] = {"plan_id": plan_id, "message": msg, "status": row["status"]}
    if row["plan"]["method"] in ("pxe", "iso"):
        out["enroll_token"] = row["enroll_token"]
    return out


@router.post("/plans/{plan_id}/rebuild", tags=["plans"])
def plan_rebuild(plan_id: int, req: RebuildRequest | None = None, user: str = Depends(api_role("operator")),
                 ident: dict = Depends(api_user), db: Database = Depends(get_db)):
    """Proxmox-Maschine nach ihrem Bauplan komplett neu aufsetzen: alte VM (mit "backup": true vorher gesichert)
    löschen, Host entfernen, neu erstellen und komplett einrichten – gleicher Name, gleiche IP. Bei einer
    bestehenden Maschine "confirm_name" = Hostname und Rolle Admin; eine halb erstellte/fehlgeschlagene VM darf
    auch ein Operator neu versuchen."""
    from .db import has_role
    from .web_plans import rebuild_plan
    req = req or RebuildRequest()
    try:
        msg = rebuild_plan(db, plan_id, req.confirm_name, req.backup, user, has_role(ident.get("role"), "admin"))
    except ValueError as e:
        _fail(e)
    return _plan_state(db, plan_id, msg)


@router.post("/plans/{plan_id}/reinstall", tags=["plans"])
def plan_reinstall(plan_id: int, user: str = Depends(api_role("operator")), db: Database = Depends(get_db)):
    """PXE/USB-Bauplan erneut verwenden: neues Einmal-Token (PXE: Neuinstallation vormerken, ISO: neuer Befehl).
    Proxmox-VMs: …/rebuild (löscht die alte VM und baut sie neu). Nicht für bestehende Hosts (Methode agent)."""
    from .web_plans import reinstall_plan
    try:
        msg = reinstall_plan(db, plan_id, user)
    except ValueError as e:
        _fail(e)
    return _plan_state(db, plan_id, msg)


@router.post("/hosts/{host_id}/remind", tags=["hosts"])
def host_remind(host_id: str, user: str = Depends(api_role("operator")), db: Database = Depends(get_db)):
    """iPhone/iPad (Gerätemodus der App): Erinnerung per Apple Push an das Gerät – ohne Inhalt („Für dieses Gerät
    gibt es offene Punkte“); was zu tun ist, zeigt die App. 409, wenn das Gerät kein Push-Token gemeldet hat oder
    Apple Push nicht eingerichtet ist."""
    from . import mobile
    host = db.get_host(host_id)
    if not host or not mobile.is_mobile(host):
        raise HTTPException(status_code=404, detail="Kein iPhone/iPad mit dieser ID")
    require_host(db, user, host_id)
    error = mobile.remind(db, host, user)
    if error:
        raise HTTPException(status_code=409, detail=error)
    return {"sent": True}


@router.post("/provisioning/mobile-enroll", tags=["hosts"])
def mobile_enroll(request: Request, user: str = Depends(api_role("operator")), body: dict[str, Any] = Body(default={}),
                  db: Database = Depends(get_db), settings=Depends(get_settings)):
    """iPhone/iPad aufnehmen: Inhalt für einen QR-Code (``payload``, JSON mit Server-Adresse, CA-Fingerabdruck und
    Einmal-Token ``device_token``; ein Gerät, 7 Tage, Rolle Client). Die syschecker-App scannt ihn und wechselt in
    den Gerätemodus. Optional ``label``."""
    from . import mobile
    from .provisioning import base_url
    return mobile.enroll_qr(db, settings, base_url(request), user, str(body.get("label") or "")[:60])
