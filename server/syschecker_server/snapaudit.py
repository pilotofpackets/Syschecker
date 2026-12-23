"""Snapshots, um die sich niemand mehr kümmert – Speicherfresser auf dem Proxmox-Storage.

Gemeldet (nur angezeigt, nie automatisch gelöscht):

- **verwaist:** Snapshot eines syschecker-Snapshot-Plans (``auto<Plan-ID>_…``), den es nicht mehr gibt, der keine
  Snapshots mehr macht oder der diese VM nicht mehr auswählt – die Rotation des Plans erfasst ihn nie wieder.
- **liegen geblieben:** automatischer Snapshot vor Updates (``sc-auto-``) bzw. eines geprüften Updates
  (``sc-guard-``), der laut Aufbewahrung schon gelöscht sein müsste (Löschen schlug fehl).
- **Sicherung hängen geblieben:** Snapshot ``vzdump`` älter als einen Tag (eine abgebrochene Proxmox-Sicherung).
- **alt:** jeder andere Snapshot (von Hand, von anderen Werkzeugen), älter als ``OLD_DAYS`` Tage.

Grundlage ist die Snapshot-Liste aus dem letzten Abgleich mit Proxmox (Detail-Abgleich der VMs).
"""

from __future__ import annotations

import json
import re
import time

from .db import Database

OLD_DAYS = 30
_PLAN_RE = re.compile(r"^auto(\d+)_")


def _plans(db: Database) -> dict[int, dict]:
    return {p["id"]: p for p in db.query("SELECT id, name, kind, target FROM vm_policies")}


def check(db: Database, vm: dict, snaps: list[dict] | None = None, at: float | None = None,
          plans: dict | None = None, members: dict | None = None) -> list[dict]:
    """-> [{name, time, age_days, kind, reason}] für die auffälligen Snapshots einer VM."""
    from . import safety, vmpolicy
    at = at or time.time()
    plans = plans if plans is not None else _plans(db)
    members = members if members is not None else {}
    if snaps is None:
        snaps = vm.get("snapshots")
        if snaps is None:
            snaps = json.loads(vm.get("snapshots_json") or "[]")
    keep_days = int(safety.config(db).get("max_days") or 0)
    out = []
    for s in snaps or []:
        name, ts = str(s.get("name") or ""), int(s.get("time") or 0)
        if not name or name == "current":
            continue
        age = (at - ts) / 86400 if ts else 0
        m = _PLAN_RE.match(name)
        kind = reason = ""
        if m:
            p = plans.get(int(m.group(1)))
            if not p:
                kind, reason = "orphan", "Plan gibt es nicht mehr – wird nie mehr rotiert"
            elif p["kind"] != "snapshot":
                kind, reason = "orphan", f"Plan „{p['name']}“ macht keine Snapshots mehr – wird nie mehr rotiert"
            else:
                key = p["id"]
                if key not in members:
                    members[key] = {(v["cluster_id"], v["vmid"]) for v in vmpolicy.vms_for(db, p["target"])}
                if (vm["cluster_id"], vm["vmid"]) not in members[key]:
                    kind, reason = "orphan", f"Plan „{p['name']}“ wählt diese VM nicht mehr aus – wird nie mehr rotiert"
        elif name.startswith((safety.SNAP_PREFIX, safety.GUARD_PREFIX)):
            if keep_days and age > keep_days + 1:
                kind, reason = "stale", (f"hätte nach {keep_days} Tagen gelöscht werden sollen (Update-Sicherheit) – "
                                         "Löschen schlug wohl fehl")
        elif name == "vzdump":
            if age > 1:
                kind, reason = "stuck", "von einer abgebrochenen Proxmox-Sicherung übrig"
        elif age > OLD_DAYS:
            kind, reason = "old", f"älter als {OLD_DAYS} Tage – noch nötig?"
        if kind:
            out.append({"name": name, "time": ts, "age_days": int(age), "kind": kind, "reason": reason})
    return out


def fleet(db: Database, at: float | None = None) -> list[dict]:
    """Alle VMs mit auffälligen Snapshots: [{cluster_id, vmid, name, cluster, snaps}] – für die Proxmox-Übersicht."""
    plans, members = _plans(db), {}
    rows = db.query("SELECT v.cluster_id, v.vmid, v.name, v.snapshots_json, c.name AS cluster FROM proxmox_vms v "
                    "JOIN proxmox_clusters c ON c.id = v.cluster_id WHERE v.template = 0 ORDER BY c.name, v.vmid")
    out = []
    for r in rows:
        items = check(db, r, at=at, plans=plans, members=members)
        if items:
            out.append({"cluster_id": r["cluster_id"], "vmid": r["vmid"], "name": r["name"] or "",
                        "cluster": r["cluster"], "snaps": items})
    return out


def rules(db: Database, vm: dict) -> list[dict]:
    """Aufbewahrung der automatischen Snapshots dieser VM zur Anzeige: [{label, count, keep, max_days}] – was wie
    lange bleibt (Pläne und Sicherheitsnetz vor Updates)."""
    from . import safety
    names = [str(s.get("name") or "") for s in vm.get("snapshots") or []]
    out = []
    for p in db.query("SELECT id, name, keep, enabled FROM vm_policies WHERE kind = 'snapshot' ORDER BY name"):
        n = sum(1 for x in names if x.startswith(f"auto{p['id']}_"))
        if n:
            out.append({"label": f"Plan „{p['name']}“", "count": n, "keep": p["keep"], "max_days": 0,
                        "enabled": bool(p["enabled"])})
    cfg = safety.config(db)
    n = sum(1 for x in names if x.startswith(safety.SNAP_PREFIX))
    if n:
        out.append({"label": "Vor Updates", "count": n, "keep": cfg["keep"], "max_days": cfg["max_days"], "enabled": True})
    return out
