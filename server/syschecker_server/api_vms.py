"""REST-API für VM-Bestellungen (z. B. aus einem Bestellportal).

Ablauf: Vorlage wählen (GET /api/v1/vm-templates) -> bestellen (POST /api/v1/vms) -> Status abfragen
(GET /api/v1/vms/{id}) bis state = ready -> steuern (POST .../actions) oder löschen (DELETE).

Maschinen ohne Agent ("managed": false) bekommen nur die Proxmox-VM und die Grundinstallation (Hostname,
Netzwerk, Benutzer, Pakete); danach greift syschecker nur noch über Proxmox zu.

Rechte: Lesen ab Betrachter, Bestellen und Steuern ab Operator. Löschen und Neu-Aufsetzen dürfen Admins
und der Benutzer, der die VM bestellt hat (z. B. der technische Benutzer des Bestellportals).
"""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field

from . import catalog, hostplan, proxmox, safety, usertz, vms
from .api import offline_reasons
from .db import Database, has_role
from .deps import api_role, api_user, get_db, get_settings
from .web_proxmox import _require_vm

router = APIRouter(prefix="/api/v1", tags=["vms"])

STATES = {"geplant": "planned", "wird erstellt": "creating", "installiert": "booting", "verbunden": "ready",
          "fertig": "ready", "fehlgeschlagen": "failed", "gelöscht": "deleted"}


class VmOrder(BaseModel):
    template: str = Field(description="Kennung der VM-Vorlage")
    hostname: str
    managed: bool | None = Field(None, description="false = fremde Maschine ohne Agent; Standard aus der Vorlage")
    cores: int | None = None
    memory: int | None = Field(None, description="MB")
    disk: str | None = Field(None, description="z. B. 40G")
    network: dict[str, Any] = Field(default_factory=dict, description="wie im Bauplan: vlan, ipv4, ipv6, dns, search")
    users: list[dict[str, Any]] = Field(default_factory=list,
                                        description="name, ssh_keys, password oder password_hash, sudo, groups, shell")
    packages: list[str] = Field(default_factory=list)
    reference: str | None = Field(None, max_length=100, description="eigene Bestellnummer des Bestellsystems")


class VmRebuild(BaseModel):
    backup: bool | None = Field(None, description="vorher per vzdump sichern; Standard aus Verwaltung → Proxmox-Umgebungen → Sicherheitsnetz")


class VmAction(BaseModel):
    action: str = Field(description="start | shutdown | reboot | stop")


def _vm_row(db: Database, plan: dict) -> dict | None:
    px = plan.get("proxmox") or {}
    if not px.get("vmid") or not px.get("cluster"):
        return None
    return vms.get_vm(db, px["cluster"], px["vmid"])


def describe(db: Database, row: dict, settings) -> dict:
    plan = row["plan"]
    px = plan.get("proxmox") or {}
    vm = _vm_row(db, plan)
    cluster = proxmox.get_cluster(db, px.get("cluster")) if px.get("cluster") else None
    out = {
        "id": row["id"], "hostname": plan["hostname"], "reference": plan.get("reference"),
        "template": plan.get("order_template"), "managed": plan.get("managed") is not False,
        "status": row["status"], "state": STATES.get(row["status"], row["status"]),
        "created_by": row["created_by"], "created_at": row["created_at"], "updated_at": row["updated_at"],
        "network": dict(plan.get("network") or {}, mac=plan.get("mac") or None),
        "size": {k: px.get(k) for k in ("cores", "memory", "disk")},
        "proxmox": None, "host": None,
        "log": usertz.log_text((row.get("log") or "").strip(), row.get("created_at")).splitlines()[-20:],
    }
    if px.get("vmid") or vm:
        out["proxmox"] = {"cluster": (cluster or {}).get("name"), "node": (vm or {}).get("node") or px.get("node"),
                          "vmid": px.get("vmid"), "status": (vm or {}).get("status"),
                          "cpu_percent": (vm or {}).get("cpu_pct"), "mem": (vm or {}).get("mem"),
                          "maxmem": (vm or {}).get("maxmem"), "maxdisk": (vm or {}).get("maxdisk"),
                          "uptime": (vm or {}).get("uptime"), "snapshots": len((vm or {}).get("snapshots") or []),
                          "last_backup": ((vm or {}).get("last_backup") or {}).get("time"),
                          "synced_at": (vm or {}).get("updated_at")}
    if row.get("host_id"):
        host = db.get_host(row["host_id"])
        if host:
            out["host"] = {"id": host["id"], "online": not offline_reasons(host, settings.offline_after),
                           "last_seen": host["last_seen"], "agent_version": host.get("agent_version"),
                           "ips": [n.get("address") for n in (host.get("facts") or {}).get("network") or []]}
    return out


def _plan_or_404(db: Database, plan_id: int) -> dict:
    row = db.get_plan(plan_id)
    if not row or row["plan"].get("method") != "proxmox":
        raise HTTPException(status_code=404, detail="VM-Bestellung nicht gefunden")
    return row


def _may_destroy(request: Request, row: dict) -> str:
    user = api_user(request)
    if has_role(user["role"], "admin") or (has_role(user["role"], "operator") and row["created_by"] == user["username"]):
        return user["username"]
    raise HTTPException(status_code=403, detail="Nur Admins oder der Besteller dürfen die VM löschen/neu aufsetzen")


@router.get("/vm-templates")
def list_vm_templates(user: str = Depends(api_role("viewer")), db: Database = Depends(get_db)):
    keys = ("name", "title", "description", "cores", "memory", "disk", "max_cores", "max_memory", "max_disk", "managed",
            "vlans")
    return [{k: t[k] for k in keys} for t in catalog.list_templates(db, enabled_only=True)]


@router.post("/vms", status_code=201)
def order_vm(order: VmOrder, request: Request, user: str = Depends(api_role("operator")),
             db: Database = Depends(get_db), settings=Depends(get_settings)):
    tpl = catalog.get_template(db, order.template)
    if not tpl or not tpl["enabled"]:
        raise HTTPException(status_code=404, detail=f"Vorlage {order.template} nicht gefunden")
    try:
        from . import pkgcatalog
        pkgcatalog.check(db, order.packages or [], "Bestellung")
        plan = catalog.order_plan(tpl, order.model_dump())
        conflicts = hostplan.plan_conflicts(db.get_profile(plan.get("profile") or ""), plan)
        if conflicts:
            raise hostplan.PlanError("; ".join(conflicts))
    except (hostplan.PlanError, ValueError) as e:
        raise HTTPException(status_code=422, detail=str(e))
    if not proxmox.configured(proxmox.load_config(db, tpl["cluster"])):
        raise HTTPException(status_code=409, detail="Proxmox-Umgebung der Vorlage ist nicht eingerichtet")
    busy = db.one("SELECT id FROM host_plans WHERE hostname = ? AND status NOT IN ('gelöscht', 'fehlgeschlagen')",
                  (plan["hostname"],)) or db.one("SELECT id FROM hosts WHERE hostname = ?", (plan["hostname"],))
    if busy:
        raise HTTPException(status_code=409, detail=f"Hostname {plan['hostname']} ist bereits vergeben")
    plan["reference"] = order.reference
    plan["order_template"] = tpl["name"]
    plan_id = db.save_plan(plan, user)
    db.plan_log(plan_id, f"Bestellt über API von {user} (Vorlage {tpl['name']}"
                         f"{', Referenz ' + order.reference if order.reference else ''})")
    db.audit(user, "vm.order", f"{plan['hostname']} ({tpl['name']}, {'mit' if plan['managed'] else 'ohne'} Agent)")
    proxmox.build_vm_async(db, plan_id)
    return describe(db, db.get_plan(plan_id), settings)


@router.get("/vms")
def list_vm_orders(reference: str = "", mine: bool = False, user: str = Depends(api_role("viewer")),
                   db: Database = Depends(get_db),
                   settings=Depends(get_settings)):
    rows = [r for r in db.list_plans() if r["plan"].get("method") == "proxmox"]
    if reference:
        rows = [r for r in rows if r["plan"].get("reference") == reference]
    if mine:
        rows = [r for r in rows if r["created_by"] == user]
    return [describe(db, r, settings) for r in rows]


@router.get("/vms/{plan_id}")
def get_vm_order(plan_id: int, user: str = Depends(api_role("viewer")), db: Database = Depends(get_db),
                 settings=Depends(get_settings)):
    return describe(db, _plan_or_404(db, plan_id), settings)


def _ensure_inventory(db: Database, row: dict) -> dict:
    px = row["plan"].get("proxmox") or {}
    if not px.get("vmid"):
        raise HTTPException(status_code=409, detail="VM ist noch nicht erstellt")
    vm = vms.get_vm(db, px["cluster"], px["vmid"])
    if not vm:
        cluster = proxmox.get_cluster(db, px["cluster"])
        try:
            vms.sync_cluster(db, cluster)
        except (proxmox.ProxmoxError, TypeError) as e:
            raise HTTPException(status_code=502, detail=f"Proxmox nicht erreichbar: {e}")
        vm = vms.get_vm(db, px["cluster"], px["vmid"])
    if not vm:
        raise HTTPException(status_code=410, detail="VM existiert in Proxmox nicht mehr")
    return vm


@router.post("/vms/{plan_id}/actions")
def vm_order_action(plan_id: int, body: VmAction, user: str = Depends(api_role("operator")),
                    db: Database = Depends(get_db), settings=Depends(get_settings)):
    if body.action not in vms.ACTIONS:
        raise HTTPException(status_code=422, detail="action: start | shutdown | reboot | stop")
    row = _plan_or_404(db, plan_id)
    vm = _ensure_inventory(db, row)
    if row["created_by"] != user:                    # eigene Bestellung: auch bevor sich der Agent gemeldet hat
        _require_vm(db, user, vm["cluster_id"], vm["vmid"])
    try:
        vms.action(db, vm["cluster_id"], vm["vmid"], body.action, by=user)
    except proxmox.ProxmoxError as e:
        raise HTTPException(status_code=502, detail=str(e))
    vms.refresh_soon(db)
    db.audit(user, f"vm.{body.action}", f"API {row['hostname']}")
    return describe(db, db.get_plan(plan_id), settings)


@router.delete("/vms/{plan_id}")
def delete_vm_order(plan_id: int, request: Request, db: Database = Depends(get_db), settings=Depends(get_settings)):
    row = _plan_or_404(db, plan_id)
    user = _may_destroy(request, row)
    px = row["plan"].get("proxmox") or {}
    if px.get("vmid") and row["status"] != "gelöscht":
        try:
            vm = _ensure_inventory(db, row)
        except HTTPException as e:
            if e.status_code != 410:          # in Proxmox schon weg: nur noch hier aufräumen
                raise
            vm = None
        if vm:
            try:
                vms.delete(db, vm["cluster_id"], vm["vmid"], by=user)
            except proxmox.ProxmoxError as e:
                raise HTTPException(status_code=502, detail=f"Löschen fehlgeschlagen: {e}")
    if row.get("host_id"):
        db.delete_host(row["host_id"])
    db.plan_log(plan_id, f"Gelöscht über API von {user}", "gelöscht")
    db.execute("UPDATE host_plans SET enroll_token = '' WHERE id = ?", (plan_id,))
    db.audit(user, "vm.delete", f"API {row['hostname']}")
    return describe(db, db.get_plan(plan_id), settings)


@router.post("/vms/{plan_id}/rebuild")
def rebuild_vm_order(plan_id: int, request: Request, body: VmRebuild | None = None, db: Database = Depends(get_db),
                     settings=Depends(get_settings)):
    row = _plan_or_404(db, plan_id)
    user = _may_destroy(request, row)
    px = row["plan"].get("proxmox") or {}
    vm = _ensure_inventory(db, row) if px.get("vmid") and row["status"] != "gelöscht" else None
    backup = safety.config(db)["backup_rebuild"] if body is None or body.backup is None else body.backup
    if not vms.rebuild(db, vm, plan_id, row.get("host_id"), f"API {user}", backup=backup):
        raise HTTPException(status_code=409, detail="VM wird gerade erstellt bzw. neu aufgesetzt")
    db.audit(user, "vm.rebuild", f"API {row['hostname']}{'' if backup else ' (ohne Backup)'}")
    return {"id": plan_id, "state": "creating", "backup": bool(vm) and backup}
