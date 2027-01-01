"""Rechte pro Hostgruppe: Benutzer mit Gruppen dürfen nur Hosts dieser Gruppen steuern (Jobs, Aktionen).

Leere Gruppenliste = alle Hosts (wie bisher). Admins sind nie eingeschränkt. Lesen bleibt für alle möglich –
die Einschränkung betrifft das Steuern.
"""

from __future__ import annotations

import json

from fastapi import HTTPException

from .db import Database


def user_groups(db: Database, username: str) -> list[str]:
    row = db.one("SELECT role, host_groups FROM users WHERE username = ?", (username,))
    if not row or row["role"] == "admin":
        return []
    return [g for g in (row["host_groups"] or "").split(",") if g]


def allowed_ids(db: Database, username: str) -> set | None:
    """None = alle Hosts erlaubt; sonst die erlaubten Host-IDs."""
    names = user_groups(db, username)
    if not names:
        return None
    from .groups import member_ids
    return member_ids(db, names)


def allowed_hosts(db: Database, username: str, hosts: list[dict]) -> list[dict]:
    ids = allowed_ids(db, username)
    return hosts if ids is None else [h for h in hosts if h["id"] in ids]


def may_operate(db: Database, username: str, host_id: str) -> bool:
    ids = allowed_ids(db, username)
    return ids is None or host_id in ids


def require_host(db: Database, username: str, host_id: str) -> None:
    if not may_operate(db, username, host_id):
        raise HTTPException(status_code=403, detail="Dieser Host gehört zu keiner deiner Gruppen")


# Was schon besteht (Zeitplan, Rollout, Bauplan, PXE-Eintrag), steuern eingeschränkte Benutzer nur, wenn es ausschließlich
# Hosts ihrer Gruppen betrifft – sonst ließe sich ein flottenweiter Zeitplan von ihnen sofort ausführen.

def require_schedule(db: Database, username: str, schedule: dict) -> None:
    from .scheduling import check_schedule_scope
    try:
        check_schedule_scope(db, username, schedule)
    except ValueError:
        raise HTTPException(status_code=403, detail="Dieser Zeitplan gilt nicht nur für Hosts deiner Gruppen") from None


def require_rollout(db: Database, username: str, rollout_id: int) -> None:
    ids = allowed_ids(db, username)
    if ids is not None and any(r["host_id"] not in ids for r in db.query(
            "SELECT DISTINCT host_id FROM rollout_hosts WHERE rollout_id = ?", (rollout_id,))):
        raise HTTPException(status_code=403, detail="Zu diesem Rollout gehören Hosts außerhalb deiner Gruppen")


def require_plan(db: Database, username: str, plan: dict | None, host_id: str | None = None) -> None:
    """Bauplan, der (schon) zu einem Host gehört. Ohne Host ist es eine neue Maschine: für Operatoren erlaubt."""
    for hid in {(plan or {}).get("host_id"), host_id} - {None, ""}:
        require_host(db, username, hid)


def require_machine(db: Database, username: str, mac: str) -> None:
    """PXE-Eintrag: gehört die MAC einem bekannten Host, muss er in den Gruppen sein (Neuinstallation löscht ihn)."""
    from .db import normalize_mac
    mac = normalize_mac(mac)
    if not mac:
        return
    for r in db.query("SELECT DISTINCT host_id FROM ip_addresses WHERE mac <> '' AND lower(mac) = ?", (mac,)):
        require_host(db, username, r["host_id"])
    for r in db.query("SELECT host_id, plan_json FROM host_plans WHERE host_id IS NOT NULL"):
        if normalize_mac(json.loads(r["plan_json"]).get("mac") or "") == mac:
            require_host(db, username, r["host_id"])


def require_vm_policy(db: Database, username: str, policy: dict) -> None:
    """VM-Plan (Sicherung, Snapshot, Wiederherstellungstest): alle VMs müssen zu Hosts der Gruppen gehören."""
    from .vmpolicy import vms_for
    ids = allowed_ids(db, username)
    if ids is not None and any(vm["host_id"] not in ids for vm in vms_for(db, policy["target"])):
        raise HTTPException(status_code=403, detail="Zu diesem Plan gehören VMs außerhalb deiner Gruppen")
