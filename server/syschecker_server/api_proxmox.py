"""REST-API für Proxmox: Umgebungen, Sicherheitsnetz, VM-Inventar (auch fremde VMs) und VM-Vorlagen.

Spiegelt die Weboberfläche (web_proxmox.py) mit denselben Rechten:
- Umgebungen und Sicherheitsnetz: Admin. Das Token-Secret wird nie ausgegeben (nur token_secret_set).
- VM-Inventar lesen: ab Betrachter. Abgleich, Aktionen, Snapshot erstellen, Backup, Ping-IP, Guest-Agent: Operator.
  Snapshot löschen/zurücksetzen, VM löschen und neu aufsetzen: Admin (mit Bestätigung über den VM-Namen).
  Benutzer mit Host-Gruppen steuern nur VMs ihrer Hosts (wie in der Weboberfläche).
- VM-Vorlagen (Katalog für Bestellungen): Lesen ab Operator, Ändern Admin. Für die Bestellung selbst siehe
  api_vms.py (/api/v1/vm-templates, /api/v1/vms).

Fehler: 400 ungültige Eingabe, 403 Rolle/Gruppe, 404 unbekannt, 409 Konflikt/läuft schon, 502 Proxmox nicht erreichbar.
"""

from __future__ import annotations

import json
import threading
import time

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import BaseModel, Field

from . import catalog, proxmox, restore, runlock, safety, teams, vmmove, vms
from .db import Database
from .deps import api_role, api_user, get_db
from .provisioning import base_url, ca_pem
from .web_proxmox import _require_vm

router = APIRouter(prefix="/api/v1", tags=["proxmox"])


def _bad(detail: str) -> HTTPException:
    return HTTPException(status_code=400, detail=detail)


def _pve_error(e: Exception) -> HTTPException:
    return HTTPException(status_code=502, detail=f"Proxmox: {e}")


# --------------------------------------------------------------------------
# Proxmox-Umgebungen
# --------------------------------------------------------------------------

class ClusterIn(BaseModel):
    name: str | None = Field(None, description="Pflicht beim Anlegen, z. B. „Standort A“")
    url: str | None = Field(None, description="https://pve1.lan:8006 (erste Node-Adresse)")
    fallback_urls: str | None = Field(None, description="weitere Node-Adressen desselben Clusters, eine je Zeile – "
                                                        "werden der Reihe nach versucht, wenn ein Node nicht erreichbar ist")
    token_id: str | None = Field(None, description="benutzer@realm!tokenname")
    token_secret: str | None = Field(None, description="leer oder weggelassen = gespeichertes Secret behalten")
    tls_mode: str | None = Field(None, description="fingerprint | ca | none")
    fingerprint: str | None = Field(None, description="SHA-256 des Server-Zertifikats (AA:BB:…); im Cluster einer je "
                                                       "Node, durch Zeilenumbruch getrennt – oder tls_mode ca mit der "
                                                       "Cluster-CA")
    ca_pem: str | None = None
    node: str | None = None
    storage: str | None = None
    bridge: str | None = None
    snippet_storage: str | None = None
    snippet_name: str | None = None
    backup_storage: str | None = Field(None, description="leer = erster Backup-Storage des Nodes")
    stage: str | None = Field(None, description="Zweck der Umgebung: prod (Produktion), test oder dev (Entwicklung)")
    node_stages: str | None = Field(None, description="einzelne Nodes mit anderem Zweck, je Zeile „pve-test = test“")
    fetch_fingerprint: bool = Field(False, description="Fingerprint jetzt vom Server abrufen und pinnen")


def _cluster_out(db: Database, c: dict) -> dict:
    out = {k: v for k, v in c.items() if k != "token_secret"}
    out["token_secret_set"] = bool(c.get("token_secret"))
    out["configured"] = proxmox.configured(c)
    out["stage_label"] = proxmox.STAGES[proxmox.stage_of(c)]
    out["sync_error"] = db.get_setting(f"pve_sync_error_{c['id']}") or ""
    return out


def _cluster_or_404(db: Database, cluster_id: int) -> dict:
    c = proxmox.get_cluster(db, cluster_id)
    if not c:
        raise HTTPException(status_code=404, detail="Proxmox-Umgebung nicht gefunden")
    return c


def _save_cluster(db: Database, user: str, body: ClusterIn, cluster_id: int | None) -> dict:
    form = body.model_dump(exclude_none=True)
    form["fetch_fingerprint"] = "1" if body.fetch_fingerprint else ""
    if cluster_id:
        form.setdefault("name", _cluster_or_404(db, cluster_id)["name"])
    try:
        cfg = proxmox.cluster_from_form(db, form, cluster_id)
    except proxmox.ClusterNameTaken as e:
        raise HTTPException(status_code=409, detail=str(e))
    except ValueError as e:
        raise _bad(str(e))
    except proxmox.ProxmoxError as e:
        raise _pve_error(e)
    cid = proxmox.save_cluster(db, cfg, cluster_id)
    db.audit(user, "proxmox.config", f"{cfg['name']}: {cfg['url']}")
    out = _cluster_out(db, proxmox.get_cluster(db, cid))
    if cfg.get("_fingerprint_errors"):
        out["fingerprint_errors"] = cfg["_fingerprint_errors"]
    return out


@router.get("/proxmox/clusters")
def list_clusters(user: str = Depends(api_role("admin")), db: Database = Depends(get_db)):
    return [_cluster_out(db, c) for c in proxmox.list_clusters(db)]


@router.post("/proxmox/clusters", status_code=201)
def create_cluster(body: ClusterIn, user: str = Depends(api_role("admin")), db: Database = Depends(get_db)):
    return _save_cluster(db, user, body, None)


@router.get("/proxmox/clusters/{cluster_id}")
def get_cluster(cluster_id: int, user: str = Depends(api_role("admin")), db: Database = Depends(get_db)):
    return _cluster_out(db, _cluster_or_404(db, cluster_id))


@router.put("/proxmox/clusters/{cluster_id}")
def update_cluster(cluster_id: int, body: ClusterIn, user: str = Depends(api_role("admin")),
                   db: Database = Depends(get_db)):
    _cluster_or_404(db, cluster_id)
    return _save_cluster(db, user, body, cluster_id)


@router.delete("/proxmox/clusters/{cluster_id}")
def delete_cluster(cluster_id: int, user: str = Depends(api_role("admin")), db: Database = Depends(get_db)):
    c = _cluster_or_404(db, cluster_id)
    proxmox.delete_cluster(db, cluster_id)
    db.audit(user, "proxmox.delete", c["name"])
    return {"deleted": True, "name": c["name"], "note": "VMs in Proxmox bleiben unverändert"}


@router.post("/proxmox/clusters/{cluster_id}/test")
def test_cluster(cluster_id: int, user: str = Depends(api_role("admin")), db: Database = Depends(get_db)):
    """Verbindungstest wie „Speichern“ in der Weboberfläche. Fehler der Verbindung stehen in error (ok = false);
    endpoints prüft jede Node-Adresse einzeln ([{url, ok, error}])."""
    cfg = _cluster_or_404(db, cluster_id)
    if not proxmox.configured(cfg):
        raise HTTPException(status_code=409, detail="Umgebung ist nicht vollständig eingerichtet (URL, Token-ID, "
                                                    "Secret)")
    info, version = proxmox.check_connection(db, cfg)
    return {"ok": not info["error"], "error": info["error"], "version": version, "nodes": info["nodes"],
            "templates": info["templates"], "bridges": info["bridges"], "storages": info["storages"],
            "snippet_problems": info["snippet_problems"], "endpoints": info.get("endpoints", [])}


@router.get("/proxmox/choices")
def cluster_choices(cluster: int = 0, user: str = Depends(api_role("operator")), db: Database = Depends(get_db)):
    """Auswahllisten einer Umgebung (Standard: erste) für Baupläne/Vorlagen."""
    if cluster:
        _cluster_or_404(db, cluster)
    c = proxmox.choices(db, cluster or None)
    return {"nodes": c["nodes"], "templates": c["templates"], "bridges": c["bridges"], "storages": c["storages"],
            "error": c["error"], "default_node": c["cfg"].get("node"), "default_bridge": c["cfg"].get("bridge"),
            "default_storage": c["cfg"].get("storage"), "stage": c["stage"], "node_stages": c["node_stages"]}


@router.get("/proxmox/firstboot-snippet")
def firstboot_snippet(request: Request, user: str = Depends(api_role("admin"))):
    """Cloud-Init-Snippet, das auf dem Snippet-Storage der Nodes liegen muss (enthält kein Geheimnis)."""
    return {"snippet": proxmox.firstboot_snippet(base_url(request), ca_pem(request))}


# --------------------------------------------------------------------------
# Sicherheitsnetz
# --------------------------------------------------------------------------

class SafetyIn(BaseModel):
    snapshot: bool | None = Field(None, description="Snapshot vor Updates")
    keep: int | None = Field(None, description="automatische Snapshots je VM behalten (1–20)")
    max_days: int | None = Field(None, description="Höchstalter automatischer Snapshots in Tagen (0–365, 0 = egal)")
    on_error: str | None = Field(None, description="block | continue")
    backup_rebuild: bool | None = Field(None, description="vor dem Neu-Aufsetzen per vzdump sichern")
    guard: bool | None = Field(None, description="Docker-/Git-Updates prüfen: Snapshot, Funktionsprüfung, aufräumen")
    guard_rollback: bool | None = Field(None, description="nicht bestandene Prüfung: Snapshot zurückspielen")
    guard_wait: int | None = Field(None, description="Wartezeit der Funktionsprüfung in Sekunden (0–900)")


@router.get("/proxmox/safety")
def get_safety(user: str = Depends(api_role("admin")), db: Database = Depends(get_db)):
    return dict(safety.config(db), on_error_choices=safety.ON_ERROR, snapshot_prefix=safety.SNAP_PREFIX)


@router.put("/proxmox/safety")
def set_safety(body: SafetyIn, user: str = Depends(api_role("admin")), db: Database = Depends(get_db)):
    if body.on_error is not None and body.on_error not in safety.ON_ERROR:
        raise _bad("on_error: block | continue")
    form = dict(safety.config(db), **body.model_dump(exclude_none=True))
    try:
        cfg = safety.save_config(db, form)
    except ValueError as e:
        raise _bad(str(e))
    db.audit(user, "proxmox.safety", json.dumps(cfg))
    return cfg


@router.get("/update-guards")
def list_update_guards(host_id: str = "", limit: int = 50, user: str = Depends(api_role("viewer")),
                       db: Database = Depends(get_db)):
    """Geprüfte Docker-/Git-Updates (neueste zuerst): state = snapshot | update | verify | rollback | recheck | ok |
    rolled_back | failed | cancelled, dazu Snapshot, Prüfungen, Job-IDs (Update, Prüfung, Prüfung nach dem
    Zurückspielen), Meldung und Ablauf."""
    from . import updateguard
    return updateguard.recent(db, host_id or None, max(1, min(limit, 500)))


# --------------------------------------------------------------------------
# VM-Inventar
# --------------------------------------------------------------------------

# „Jetzt sichern“ ohne Ziel (Backup-Storage der Umgebung): Stand in der Datenbank, Sperre über runlock – gilt so
# für alle Prozesse und für mehrere syschecker-Server hinter einem Load Balancer
def _api_backup_names(cluster_id: int, vmid: int) -> tuple[str, str]:
    return f"vm_backup_api:{cluster_id}:{vmid}", f"vmbackup:{cluster_id}:{vmid}"


def _api_backup_job(db: Database, cluster_id: int, vmid: int) -> dict | None:
    setting, lock = _api_backup_names(cluster_id, vmid)
    try:
        job = json.loads(db.get_setting(setting) or "null")
    except ValueError:
        job = None
    if not isinstance(job, dict):
        return None
    if job.get("state") == "running" and not runlock.held(db, lock):
        # Sperre frei: Entweder ist die Sicherung gerade fertig geworden (sie schreibt ihr Ergebnis, bevor sie die
        # Sperre freigibt) – oder der Prozess, der sie ausführte, gibt es nicht mehr. Deshalb nach der Prüfung neu
        # lesen; nur ein weiterhin „laufender“ Stand derselben Sicherung gilt als abgebrochen.
        try:
            fresh = json.loads(db.get_setting(setting) or "null")
        except ValueError:
            fresh = None
        if isinstance(fresh, dict) and not (fresh.get("state") == "running"
                                            and fresh.get("started_at") == job.get("started_at")):
            return fresh
        job.update(state="failed", error="abgebrochen – syschecker wurde währenddessen neu gestartet",
                   finished_at=job.get("finished_at") or int(time.time()))
        db.set_setting(setting, json.dumps(job))
    return job


def _vm_out(vm: dict, detail: bool = False) -> dict:
    out = dict(vm)
    guest_raw = out.pop("guest_json", None)
    out["template"] = bool(out.get("template"))
    out["macs"] = [m for m in (out.get("macs") or "").split(",") if m]
    out["ping_alert"] = bool(out.get("ping_alert"))
    out["down_alert"] = bool(out.get("down_alert"))
    out["adopted"] = bool(out.get("adopted"))
    out["auto_start"] = bool(out.get("auto_start"))
    out["ip"] = out.get("ip_manual") or out.get("ip_guest") or ""
    out["snapshots"] = [dict(s, auto=str(s.get("name") or "").startswith((safety.SNAP_PREFIX, safety.GUARD_PREFIX)))
                        for s in out.get("snapshots") or []]
    if detail:
        try:
            out["guest"] = json.loads(guest_raw or "null")
        except ValueError:
            out["guest"] = None
    return out


def _vm_or_404(db: Database, cluster_id: int, vmid: int, templates: bool = True) -> dict:
    vm = vms.get_vm(db, cluster_id, vmid)
    if not vm or (not templates and vm["template"]):
        raise HTTPException(status_code=404, detail="VM nicht im Inventar" if not vm else "Templates werden hier "
                                                                                           "nicht bearbeitet")
    return vm


def _no_template(vm: dict) -> None:
    if vm["template"]:
        raise HTTPException(status_code=409, detail="Templates werden nicht gesteuert")


def _check_name(vm: dict, confirm_name: str, what: str) -> None:
    if (confirm_name or "").strip() != (vm["name"] or str(vm["vmid"])):
        raise _bad(f"Zum {what} den Namen der VM exakt in confirm_name angeben")


@router.get("/proxmox/snapshots/cleanup")
def snapshot_cleanup(user: str = Depends(api_role("viewer")), db: Database = Depends(get_db)):
    """Snapshots zum Aufräumen: je VM die auffälligen – ``orphan`` (Plan gelöscht/geändert, wird nie mehr rotiert),
    ``stale`` (automatischer Update-Snapshot, der laut Aufbewahrung weg sein müsste), ``stuck`` (``vzdump`` einer
    abgebrochenen Sicherung), ``old`` (älter als 30 Tage). Nur Anzeige – gelöscht wird nichts automatisch."""
    from . import snapaudit
    return snapaudit.fleet(db)


@router.get("/proxmox/capacity")
def get_capacity(user: str = Depends(api_role("viewer")), db: Database = Depends(get_db)):
    """Arbeitsspeicher (Byte) und Kerne je Node und gesamt: von laufenden VMs genutzt, an sie vergeben, vorhanden."""
    return vms.capacity(db, vms.list_vms(db))


@router.get("/proxmox/vms")
def list_vms(q: str = "", cluster_id: int = 0, status: str = "", template: bool | None = None, host_id: str = "",
             user: str = Depends(api_role("viewer")), db: Database = Depends(get_db)):
    """Alle VMs und Templates aller Umgebungen (auch fremde, nicht bestellte VMs) aus dem Inventar."""
    rows = vms.list_vms(db)
    if q:
        ql = q.lower()
        rows = [r for r in rows if ql in (r["name"] or "").lower() or ql in (r["hostname"] or "").lower()
                or ql == str(r["vmid"]) or ql in (r["node"] or "").lower()]
    if cluster_id:
        rows = [r for r in rows if r["cluster_id"] == cluster_id]
    if status:
        rows = [r for r in rows if r["status"] == status]
    if template is not None:
        rows = [r for r in rows if bool(r["template"]) == template]
    if host_id:
        rows = [r for r in rows if r.get("host_id") == host_id]
    return [_vm_out(r) for r in rows]


@router.get("/proxmox/sync")
def sync_state(user: str = Depends(api_role("viewer")), db: Database = Depends(get_db)):
    """Zeitpunkt des letzten Abgleichs und Fehler je Umgebung."""
    errors = {c["name"]: db.get_setting(f"pve_sync_error_{c['id']}") for c in proxmox.list_clusters(db)}
    return {"last_sync": int(db.get_setting("pve_last_sync") or 0), "errors": {k: v for k, v in errors.items() if v}}


@router.post("/proxmox/sync")
def sync_now(user: str = Depends(api_role("operator")), db: Database = Depends(get_db)):
    """Alle Umgebungen jetzt abgleichen (inkl. Details: MACs, Snapshots, Backups, Guest-Agent)."""
    result = vms.sync_all(db, details=True)
    db.audit(user, "vms.sync", str(result)[:200])
    out = {}
    for c in proxmox.list_clusters(db):
        if c["name"] not in result:
            continue
        if isinstance(result[c["name"]], str):
            out[c["name"]] = {"ok": False, "error": result[c["name"]]}
        else:
            n_vms, n_tpl = vms.cluster_counts(db, c["id"])
            out[c["name"]] = {"ok": True, "vms": n_vms, "templates": n_tpl}
    return {"clusters": out, "last_sync": int(db.get_setting("pve_last_sync") or 0)}


@router.get("/proxmox/vms/{cluster_id}/{vmid}")
def get_vm(cluster_id: int, vmid: int, user: str = Depends(api_role("viewer")), db: Database = Depends(get_db)):
    """Details einer VM: Status, Snapshots, Backups, Guest-Agent-Infos, Ping, Host und Bauplan."""
    vm = _vm_or_404(db, cluster_id, vmid)
    out = _vm_out(vm, detail=True)
    host = db.get_host(vm["host_id"]) if vm.get("host_id") else None
    plan = db.get_plan(vm["plan_id"]) if vm.get("plan_id") else None
    out["host"] = {"id": host["id"], "hostname": host["hostname"], "last_seen": host["last_seen"]} if host else None
    out["plan"] = {"id": plan["id"], "hostname": plan["hostname"], "status": plan["status"]} if plan else None
    jobs = [j for j in (_api_backup_job(db, cluster_id, vmid), _once_job(db, cluster_id, vmid)) if j]
    out["backup_job"] = max(jobs, key=lambda j: j.get("started_at") or 0) if jobs else None   # der jüngere zählt
    out["actions"] = list(vms.ACTIONS)
    return out


@router.get("/proxmox/vms/{cluster_id}/{vmid}/trends")
def get_vm_trends(cluster_id: int, vmid: int, range_: str = Query("1d", alias="range",
                                                                  description="1d | 7d | 30d | 90d | 1y"),
                  user: str = Depends(api_role("viewer")), db: Database = Depends(get_db)):
    """Verlauf einer VM. Mit Agent: die Werte des Hosts (wie ``/hosts/{id}/trends``); fremde VM ohne Agent: CPU und
    Arbeitsspeicher aus Proxmox, bei Containern auch die Platte, dazu die Antwortzeit."""
    vm = _vm_or_404(db, cluster_id, vmid)
    from . import trends
    try:
        return trends.series(db, trends.vm_series_subject(vm), range_)
    except ValueError as e:
        raise HTTPException(status_code=422, detail=str(e))


class ActionIn(BaseModel):
    action: str = Field(description="start | shutdown | reboot | stop")


@router.post("/proxmox/vms/{cluster_id}/{vmid}/actions")
def vm_action(cluster_id: int, vmid: int, body: ActionIn, user: str = Depends(api_role("operator")),
              db: Database = Depends(get_db)):
    if body.action not in vms.ACTIONS:
        raise _bad("action: " + " | ".join(vms.ACTIONS))
    vm = _vm_or_404(db, cluster_id, vmid)
    _require_vm(db, user, cluster_id, vmid)
    _no_template(vm)
    try:
        upid = vms.action(db, cluster_id, vmid, body.action, by=user)
    except proxmox.ProxmoxError as e:
        raise _pve_error(e)
    vms.refresh_soon(db)
    db.audit(user, f"vm.{body.action}", f"{cluster_id}/{vmid}")
    return {"cluster_id": cluster_id, "vmid": vmid, "action": body.action, "upid": upid,
            "message": f"VM {vmid}: {vms.ACTIONS[body.action]} ausgelöst"}


class SnapshotIn(BaseModel):
    name: str = Field(description="Buchstabe am Anfang, dann Buchstaben, Ziffern, _ und - (2–40)")
    description: str = ""
    vmstate: bool = Field(False, description="RAM-Inhalt mitsichern (nur QEMU)")


class RollbackIn(BaseModel):
    confirm_name: str = Field("", description="Name der VM zur Bestätigung")
    start: bool = Field(False, description="VM danach starten")


@router.post("/proxmox/vms/{cluster_id}/{vmid}/snapshots", status_code=201)
def snapshot_create(cluster_id: int, vmid: int, body: SnapshotIn, user: str = Depends(api_role("operator")),
                    db: Database = Depends(get_db)):
    vm = _vm_or_404(db, cluster_id, vmid, templates=False)
    _require_vm(db, user, cluster_id, vmid)
    name = body.name.strip()
    if not vms.SNAP_NAME_RE.match(name):
        raise _bad("Snapshot-Name: Buchstabe am Anfang, dann Buchstaben, Ziffern, _ und - (2–40)")
    if name in {s["name"] for s in vm["snapshots"]}:
        raise HTTPException(status_code=409, detail=f"Snapshot {name} gibt es schon")
    try:
        vms.snapshot(db, vm, name, body.description.strip()[:200] or f"von {user} über syschecker", body.vmstate, by=user)
    except proxmox.ProxmoxError as e:
        raise _pve_error(e)
    db.audit(user, "vm.snapshot.create", f"{vm['cluster']}/{vmid} {vm['name']}: {name}")
    return {"name": name, "snapshots": _vm_out(vms.get_vm(db, cluster_id, vmid))["snapshots"]}


def _snapshot_or_404(vm: dict, name: str) -> None:
    if name not in {s["name"] for s in vm["snapshots"]}:
        raise HTTPException(status_code=404, detail="Snapshot nicht (mehr) vorhanden")


@router.delete("/proxmox/vms/{cluster_id}/{vmid}/snapshots/{name}")
def snapshot_delete(cluster_id: int, vmid: int, name: str, user: str = Depends(api_role("admin")),
                    db: Database = Depends(get_db)):
    vm = _vm_or_404(db, cluster_id, vmid, templates=False)
    _require_vm(db, user, cluster_id, vmid)
    _snapshot_or_404(vm, name)
    try:
        vms.snapshot_delete(db, vm, name, by=user)
    except proxmox.ProxmoxError as e:
        raise _pve_error(e)
    db.audit(user, "vm.snapshot.delete", f"{vm['cluster']}/{vmid} {vm['name']}: {name}")
    return {"deleted": name, "snapshots": _vm_out(vms.get_vm(db, cluster_id, vmid))["snapshots"]}


@router.post("/proxmox/vms/{cluster_id}/{vmid}/snapshots/{name}/rollback")
def snapshot_rollback(cluster_id: int, vmid: int, name: str, body: RollbackIn,
                      user: str = Depends(api_role("admin")), db: Database = Depends(get_db)):
    """VM auf einen Snapshot zurücksetzen – alles danach Geänderte geht verloren."""
    vm = _vm_or_404(db, cluster_id, vmid, templates=False)
    _require_vm(db, user, cluster_id, vmid)
    _check_name(vm, body.confirm_name, "Zurücksetzen")
    _snapshot_or_404(vm, name)
    try:
        vms.rollback(db, vm, name, body.start, by=user)
    except proxmox.ProxmoxError as e:
        raise _pve_error(e)
    db.audit(user, "vm.snapshot.rollback", f"{vm['cluster']}/{vmid} {vm['name']}: {name}")
    return {"rolled_back": name, "started": body.start}


def _once_job(db: Database, cluster_id: int, vmid: int) -> dict | None:
    """Letzte einmalige Sicherung an ein Ziel – im Format von backup_job (state, storage, error …)."""
    from . import vmpolicy
    o = vmpolicy.last_once(db, cluster_id, vmid)
    if not o:
        return None
    return {"state": o["state"], "started_at": o["started_at"], "finished_at": o["finished_at"], "by": o["by_user"],
            "storage": o["message"] if o["state"] == "ok" else None,
            "error": o["message"] if o["state"] == "failed" else None,
            "target1_id": o["target1_id"], "target2_id": o["target2_id"],
            "progress": o["message"] if o["state"] == "running" else None,
            "progress_percent": vmpolicy.progress_percent(o["message"]) if o["state"] == "running" else None}


class BackupIn(BaseModel):
    notes: str = Field("", max_length=200, description="Notiz am Backup (Standard: Benutzer und Zeitpunkt)")
    target1_id: int | None = Field(None, description="Sicherungsziel (GET /vm-backup-targets) – auch extern, z. B. "
                                                     "Restic. Ohne: Backup-Storage der Umgebung")
    target2_id: int | None = Field(None, description="optional zusätzlich an einen zweiten Ort")


def _run_backup(db: Database, vm: dict, notes: str, job: dict) -> None:
    setting, lock = _api_backup_names(vm["cluster_id"], vm["vmid"])
    try:
        storage = safety.backup_vm(db, vm, notes)
        try:
            vms.refresh_backups(db, vm)
        except proxmox.ProxmoxError:
            pass                       # kommt mit dem nächsten Detail-Abgleich
        job.update(storage=storage, finished_at=int(time.time()), state="ok")
    except (proxmox.ProxmoxError, OSError) as e:
        job.update(error=str(e), finished_at=int(time.time()), state="failed")
    finally:
        if job["state"] == "running":            # unerwarteter Fehler
            job.update(error="unerwarteter Fehler, siehe Server-Protokoll", finished_at=int(time.time()),
                       state="failed")
        db.set_setting(setting, json.dumps(job))
        runlock.release(db, lock)


@router.post("/proxmox/vms/{cluster_id}/{vmid}/backup", status_code=202)
def backup_now(cluster_id: int, vmid: int, body: BackupIn | None = None, user: str = Depends(api_role("operator")),
               db: Database = Depends(get_db)):
    """Einmalige Sicherung per vzdump: mit ``target1_id`` an dieses Sicherungsziel (auch extern, z. B. Restic auf der
    Storage Box; optional ``target2_id`` zusätzlich), sonst auf den Backup-Storage der Umgebung (Standard: erster
    Backup-Storage des Nodes). Läuft im Hintergrund; Stand unter GET /proxmox/vms/{cluster_id}/{vmid} → backup_job."""
    vm = _vm_or_404(db, cluster_id, vmid)
    _require_vm(db, user, cluster_id, vmid)
    _no_template(vm)
    if body and body.target1_id:                       # an ein Sicherungsziel (Stand in der Datenbank)
        from . import vmpolicy
        try:
            vmpolicy.backup_once(db, vm, body.target1_id, body.target2_id, user)
        except ValueError as e:
            raise HTTPException(status_code=409 if "läuft bereits" in str(e) else 422, detail=str(e))
        db.audit(user, "vm.backup", f"{vm['cluster']}/{vmid} {vm['name']} → Ziel {body.target1_id}")
        return dict(_once_job(db, cluster_id, vmid), cluster_id=cluster_id, vmid=vmid)
    setting, lock = _api_backup_names(cluster_id, vmid)
    if not runlock.acquire(db, lock, owner=user):
        raise HTTPException(status_code=409, detail="Für diese VM läuft bereits eine Sicherung")
    job = {"state": "running", "started_at": int(time.time()), "by": user, "storage": None, "error": None,
           "finished_at": None}
    db.set_setting(setting, json.dumps(job))
    notes = ((body.notes if body else "").strip()
             or f"syschecker: Sicherung von {{{{guestname}}}} über API ({user})")
    threading.Thread(target=_run_backup, args=(db, vm, notes, dict(job)), name=f"vm-backup-{cluster_id}-{vmid}",
                     daemon=True).start()
    db.audit(user, "vm.backup", f"{vm['cluster']}/{vmid} {vm['name']}")
    return dict(job, cluster_id=cluster_id, vmid=vmid)


class MigrateIn(BaseModel):
    node: str = Field(description="Ziel-Node in derselben Umgebung")


class MoveIn(BaseModel):
    cluster: int = Field(description="ID der Ziel-Umgebung (z. B. Produktion)")
    node: str = Field("", description="Ziel-Node; seine Adresse muss in der Ziel-Umgebung hinterlegt sein "
                                      "(leer = erster erreichbarer)")
    storage: str = Field(description="Storage in der Ziel-Umgebung für alle Platten")
    bridge: str = Field(description="Bridge in der Ziel-Umgebung für alle Netzwerkkarten")
    delete_source: bool = Field(False, description="Quell-VM nach erfolgreichem Umzug löschen (sonst bleibt sie "
                                                   "ausgeschaltet stehen)")
    confirm_name: str = Field("", description="Name der VM zur Bestätigung")


@router.post("/proxmox/vms/{cluster_id}/{vmid}/migrate", status_code=202)
def vm_migrate(cluster_id: int, vmid: int, body: MigrateIn, user: str = Depends(api_role("operator")),
               db: Database = Depends(get_db)):
    """Auf einen anderen Node derselben Umgebung verschieben (laufende VMs live, lokale Platten werden mitkopiert;
    Container mit kurzem Neustart). Läuft im Hintergrund; Stand unter GET /proxmox/vm-moves/{move_id}."""
    vm = _vm_or_404(db, cluster_id, vmid)
    _require_vm(db, user, cluster_id, vmid)
    _no_template(vm)
    try:
        move_id = vmmove.start_node_move(db, vm, body.node, user)
    except ValueError as e:
        raise _bad(str(e))
    except proxmox.ProxmoxError as e:
        raise _pve_error(e)
    db.audit(user, "vm.migrate", f"{vm['cluster']}/{vmid} {vm['name']} → {body.node}")
    return vmmove.get_move(db, move_id)


@router.post("/proxmox/vms/{cluster_id}/{vmid}/move", status_code=202)
def vm_move(cluster_id: int, vmid: int, body: MoveIn, user: str = Depends(api_role("admin")),
            db: Database = Depends(get_db)):
    """In eine andere Proxmox-Umgebung verschieben, z. B. von Test nach Produktion (Proxmox-Remote-Migration,
    von Proxmox als experimentell gekennzeichnet). Der Quell-Cluster verbindet sich dazu selbst mit dem Ziel-Node
    (Port 8006) und bekommt für diesen Auftrag Token und Fingerprint der Ziel-Umgebung. Bauplan und
    Sicherungspläne werden danach umgestellt. Läuft im Hintergrund; Stand unter GET /proxmox/vm-moves/{move_id}."""
    vm = _vm_or_404(db, cluster_id, vmid)
    _no_template(vm)
    _check_name(vm, body.confirm_name, "Verschieben")
    try:
        move_id = vmmove.start_cluster_move(db, vm, body.cluster, body.node, body.storage, body.bridge,
                                            body.delete_source, user)
    except ValueError as e:
        raise _bad(str(e))
    except proxmox.ProxmoxError as e:
        raise _pve_error(e)
    m = vmmove.get_move(db, move_id)
    db.audit(user, "vm.move", f"{vm['cluster']}/{vmid} {vm['name']} → {m['dst_cluster']}/{m['dst_vmid']}"
             f"{' (Quelle wird gelöscht)' if body.delete_source else ''}")
    return m


@router.get("/proxmox/vm-moves")
def list_moves(limit: int = 50, user: str = Depends(api_role("viewer")), db: Database = Depends(get_db)):
    """Umzüge (Node → Node und Umgebung → Umgebung), neueste zuerst; status läuft | Abgleich | fertig | fehlgeschlagen."""
    return vmmove.moves(db, limit=max(1, min(int(limit), 500)))


@router.get("/proxmox/vm-moves/{move_id}")
def get_move(move_id: int, user: str = Depends(api_role("viewer")), db: Database = Depends(get_db)):
    m = vmmove.get_move(db, move_id)
    if not m:
        raise HTTPException(status_code=404, detail="Umzug nicht gefunden")
    return m


class IpIn(BaseModel):
    ip: str = Field("", description="feste IPv4 für den Ping; leer = vom Guest-Agent bzw. aus Cloud-Init")


@router.put("/proxmox/vms/{cluster_id}/{vmid}/ip")
def set_ip(cluster_id: int, vmid: int, body: IpIn, user: str = Depends(api_role("operator")),
           db: Database = Depends(get_db)):
    try:
        ip = vms.clean_ip(body.ip)
    except ValueError as e:
        raise _bad(str(e))
    _vm_or_404(db, cluster_id, vmid)
    _require_vm(db, user, cluster_id, vmid)
    vms.set_ip_manual(db, cluster_id, vmid, ip)
    db.audit(user, "vm.ip", f"{cluster_id}/{vmid} {ip or 'automatisch'}")
    return {"ip_manual": ip}


class AdoptIn(BaseModel):
    adopted: bool = Field(..., description="true = ohne Agent in der Serverliste führen")


@router.put("/proxmox/vms/{cluster_id}/{vmid}/adopted")
def set_adopted(cluster_id: int, vmid: int, body: AdoptIn, user: str = Depends(api_role("operator")),
                db: Database = Depends(get_db)):
    """VM ohne Agent in der Serverliste führen oder wieder herausnehmen; an der VM selbst ändert sich nichts."""
    vm = _vm_or_404(db, cluster_id, vmid, templates=False)
    _require_vm(db, user, cluster_id, vmid)
    vms.set_adopted(db, cluster_id, vmid, body.adopted)
    db.audit(user, "vm.adopt" if body.adopted else "vm.release", f"{vm['cluster']}/{vmid} {vm['name']}")
    return {"adopted": body.adopted}


class AutoStartIn(BaseModel):
    enabled: bool = Field(..., description="true = nach einem unerwarteten Ausfall automatisch wieder starten")


@router.put("/proxmox/vms/{cluster_id}/{vmid}/auto-start")
def set_auto_start(cluster_id: int, vmid: int, body: AutoStartIn, user: str = Depends(api_role("operator")),
                   db: Database = Depends(get_db)):
    """Automatischer Start nach einem unerwarteten Ausfall: höchstens einmal je Ausfall, nur mit genug freiem
    Arbeitsspeicher auf dem Node, nicht nach dem Ausschalten über syschecker oder Proxmox."""
    vm = _vm_or_404(db, cluster_id, vmid, templates=False)
    _require_vm(db, user, cluster_id, vmid)
    vms.set_auto_start(db, cluster_id, vmid, body.enabled)
    db.audit(user, "vm.auto_start", f"{vm['cluster']}/{vmid} {vm['name']}: {'an' if body.enabled else 'aus'}")
    return {"auto_start": body.enabled}


class VmTeamIn(BaseModel):
    team: str | int | None = Field(None, description="Name oder ID; leer = keins")


@router.put("/proxmox/vms/{cluster_id}/{vmid}/team")
def set_team(cluster_id: int, vmid: int, body: VmTeamIn, user: str = Depends(api_role("operator")),
             db: Database = Depends(get_db)):
    """Team einer VM ohne Agent: bekommt die Meldungen zu Ausfall, Ping und Sicherung. Für VMs mit Agent gilt das Team der
    Maschine (409)."""
    vm = _vm_or_404(db, cluster_id, vmid, templates=False)
    _require_vm(db, user, cluster_id, vmid)
    if vm["host_id"]:
        raise HTTPException(status_code=409, detail="Auf dieser VM läuft ein Agent – das Team an der Maschine eintragen")
    t = teams.get_team(db, str(body.team)) if body.team not in (None, "") else None
    if body.team not in (None, "") and not t:
        raise HTTPException(status_code=400, detail="Team gibt es nicht")
    teams.set_vm_team(db, cluster_id, vmid, t)
    db.audit(user, "vm.team", f"{vm['cluster']}/{vmid} {vm['name']}: {t['name'] if t else '–'}")
    return {"team_id": t["id"] if t else None, "team": t["name"] if t else ""}


@router.post("/proxmox/vms/{cluster_id}/{vmid}/guest")
def guest_refresh(cluster_id: int, vmid: int, user: str = Depends(api_role("operator")),
                  db: Database = Depends(get_db)):
    """Guest-Agent-Infos jetzt lesen – nur lesend, daher auch für fremde VMs."""
    vm = _vm_or_404(db, cluster_id, vmid)
    try:
        info = vms.refresh_guest(db, vm)
    except proxmox.ProxmoxError as e:
        raise HTTPException(status_code=502, detail=f"Guest-Agent: {e}")
    if info.get("error"):
        raise HTTPException(status_code=409, detail=f"Guest-Agent antwortet nicht: {info['error']}")
    return {"guest": info}


@router.delete("/proxmox/vms/{cluster_id}/{vmid}")
def delete_vm(cluster_id: int, vmid: int, confirm_name: str = "", delete_host: bool = False,
              user: str = Depends(api_role("admin")), db: Database = Depends(get_db)):
    """VM samt Festplatten und Snapshots löschen (läuft sie, wird sie erst gestoppt). confirm_name = Name der VM."""
    vm = _vm_or_404(db, cluster_id, vmid)
    _check_name(vm, confirm_name, "Löschen")
    if vm["template"]:
        raise HTTPException(status_code=409, detail="Templates werden nicht gelöscht")
    try:
        vms.delete(db, cluster_id, vmid, by=user)
    except proxmox.ProxmoxError as e:
        raise HTTPException(status_code=502, detail=f"Löschen fehlgeschlagen: {e}")
    host_deleted = bool(delete_host and vm.get("host_id"))
    if host_deleted:
        db.delete_host(vm["host_id"])
    db.audit(user, "vm.delete", f"{vm['cluster']}/{vmid} {vm['name']}")
    return {"deleted": True, "vmid": vmid, "name": vm["name"], "host_deleted": host_deleted}


class RebuildIn(BaseModel):
    confirm_name: str = Field("", description="Name der VM zur Bestätigung")
    backup: bool | None = Field(None, description="vorher per vzdump sichern; Standard aus dem Sicherheitsnetz")


@router.post("/proxmox/vms/{cluster_id}/{vmid}/rebuild", status_code=202)
def rebuild_vm(cluster_id: int, vmid: int, body: RebuildIn, user: str = Depends(api_role("admin")),
               db: Database = Depends(get_db)):
    """VM löschen und nach ihrem Bauplan neu erstellen (im Hintergrund, Fortschritt im Bauplan)."""
    vm = _vm_or_404(db, cluster_id, vmid)
    if not vm.get("plan_id"):
        raise HTTPException(status_code=409, detail="Neu aufsetzen geht nur für VMs mit Bauplan")
    _check_name(vm, body.confirm_name, "Neu-Aufsetzen")
    backup = safety.config(db)["backup_rebuild"] if body.backup is None else body.backup
    if not vms.rebuild(db, vm, vm["plan_id"], vm.get("host_id"), user, backup=backup):
        raise HTTPException(status_code=409, detail="Für diesen Bauplan läuft bereits ein Erstellen/Neu-Aufsetzen")
    db.audit(user, "vm.rebuild", f"{vm['cluster']}/{vmid} {vm['name']}{'' if backup else ' (ohne Backup)'}")
    return {"plan_id": vm["plan_id"], "state": "creating", "backup": backup}


# --------------------------------------------------------------------------
# VM-Vorlagen (Katalog für Bestellungen) – Verwaltung
# --------------------------------------------------------------------------

class VmTemplateIn(BaseModel):
    name: str | None = Field(None, description="Kennung: Kleinbuchstaben, Ziffern, . _ -")
    title: str | None = None
    description: str | None = None
    enabled: bool | None = None
    cluster: int | None = Field(None, description="ID der Proxmox-Umgebung")
    node: str | None = None
    template: int | None = Field(None, description="VMID des Proxmox-Templates")
    cores: int | None = None
    memory: int | None = Field(None, description="MB")
    disk: str | None = Field(None, description="z. B. 20G")
    bridge: str | None = None
    storage: str | None = None
    profile: str | None = None
    managed: str | None = Field(None, description="both | managed | unmanaged")
    max_cores: int | None = None
    max_memory: int | None = None
    max_disk: int | None = Field(None, description="GB")
    vlans: str | None = Field(None, description="'' = kein VLAN, '*' = alle, '30,40-49'")
    packages: list[str] | None = None


def _template_or_404(db: Database, tid: int) -> dict:
    tpl = catalog.get_template(db, tid)
    if not tpl:
        raise HTTPException(status_code=404, detail="VM-Vorlage nicht gefunden")
    return tpl


def _save_template(db: Database, user: str, body: VmTemplateIn, base: dict, tid: int | None) -> dict:
    form = dict(base, **body.model_dump(exclude_none=True))
    packages = form.pop("packages", None) or []
    form["enabled"] = "1" if form.get("enabled", True) else "0"
    try:
        data = catalog.save_form(db, form, packages, tid)
    except catalog.NameTaken as e:
        raise HTTPException(status_code=409, detail=str(e))
    except ValueError as e:
        raise _bad(str(e))
    db.audit(user, "vm_template.save", data["name"])
    return catalog.get_template(db, data["id"])


@router.get("/proxmox/vm-templates")
def list_templates(user: str = Depends(api_role("operator")), db: Database = Depends(get_db)):
    """Alle VM-Vorlagen samt Konfiguration (auch abgeschaltete)."""
    return catalog.list_templates(db)


@router.get("/proxmox/vm-templates/{tid}")
def get_template(tid: int, user: str = Depends(api_role("operator")), db: Database = Depends(get_db)):
    return _template_or_404(db, tid)


@router.post("/proxmox/vm-templates", status_code=201)
def create_template(body: VmTemplateIn, user: str = Depends(api_role("admin")), db: Database = Depends(get_db)):
    return _save_template(db, user, body, {k: v for k, v in catalog.DEFAULTS.items() if k != "packages"}, None)


@router.put("/proxmox/vm-templates/{tid}")
def update_template(tid: int, body: VmTemplateIn, user: str = Depends(api_role("admin")),
                    db: Database = Depends(get_db)):
    """Nur übergebene Felder ändern sich."""
    return _save_template(db, user, body, _template_or_404(db, tid), tid)


@router.delete("/proxmox/vm-templates/{tid}")
def delete_template(tid: int, user: str = Depends(api_role("admin")), db: Database = Depends(get_db)):
    tpl = _template_or_404(db, tid)
    catalog.delete(db, tid)
    db.audit(user, "vm_template.delete", str(tid))
    return {"deleted": True, "name": tpl["name"]}


class RestoreIn(BaseModel):
    volid: str = Field(description="Backup (volid aus GET /api/v1/proxmox/vms/{cluster_id}/{vmid}, Feld backups)")
    mode: str = Field("new", description="new = als neue VM (Netz getrennt, nicht gestartet), replace = bestehende VM "
                                         "überschreiben (nur Admin, confirm_name nötig)")
    name: str = Field("", description="nur new: Name der neuen VM (leer = <Name>-restore)")
    storage: str = Field("", description="Ziel-Storage für die Platten (leer = wie im Backup)")
    start: bool | None = Field(None, description="danach starten (Standard: new nein, replace ja wenn sie lief)")
    network: bool | None = Field(None, description="nur new: Netzwerkkarten verbunden lassen (Standard: getrennt)")
    backup_first: bool = Field(True, description="nur replace: vorher den aktuellen Stand sichern")
    confirm_name: str = Field("", description="nur replace: Name der VM zur Bestätigung")


@router.post("/proxmox/vms/{cluster_id}/{vmid}/restore", status_code=202)
def vm_restore(cluster_id: int, vmid: int, body: RestoreIn, request: Request, user: str = Depends(api_role("operator")),
               db: Database = Depends(get_db)):
    """VM aus einem Backup wiederherstellen (läuft im Hintergrund; Stand: GET /api/v1/proxmox/restores/{id})."""
    from .db import has_role
    vm = _vm_or_404(db, cluster_id, vmid)
    _require_vm(db, user, cluster_id, vmid)
    data = {k: v for k, v in body.model_dump().items() if v is not None}
    try:
        opts = restore.validate(vm, data)
        if opts["mode"] == "replace" and not has_role(api_user(request)["role"], "admin"):
            raise HTTPException(status_code=403, detail="Eine VM ersetzen dürfen nur Admins")
        rid = restore.start(db, vm, opts, user)
    except ValueError as e:
        raise _bad(str(e))
    db.audit(user, f"vm.restore_{opts['mode']}", f"{cluster_id}/{vmid} {opts['volid']} (API)")
    return restore.get(db, rid)


@router.get("/proxmox/vms/{cluster_id}/{vmid}/restores")
def vm_restores(cluster_id: int, vmid: int, user: str = Depends(api_role("viewer")), db: Database = Depends(get_db)):
    """Letzte Wiederherstellungen dieser VM (auch als neue VM) mit Schritten und Ergebnis."""
    _vm_or_404(db, cluster_id, vmid)
    return restore.history(db, cluster_id, vmid, limit=50)


@router.get("/proxmox/restores/{rid}")
def restore_status(rid: int, user: str = Depends(api_role("viewer")), db: Database = Depends(get_db)):
    r = restore.get(db, rid)
    if not r:
        raise HTTPException(status_code=404, detail="Wiederherstellung nicht gefunden")
    return r
