"""REST-API: Berichte und Exporte, Patch-Bericht, Audit-Log, Suche, Übersicht (Dashboard)."""

from __future__ import annotations

import time

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import Response

from . import export, scheduling
from .db import Database
from .deps import api_role, get_db

router = APIRouter(prefix="/api/v1", tags=["reports"])


def _download(data: bytes, filename: str, mime: str) -> Response:
    return Response(data, media_type=mime, headers={"Content-Disposition": f'attachment; filename="{filename}"',
                                                    "Cache-Control": "no-store"})


@router.get("/exports")
def export_kinds(user: str = Depends(api_role("viewer"))):
    """Verfügbare Exporte (Kennung -> Beschreibung)."""
    return export.KINDS


@router.get("/exports/{kind}")
def export_data(kind: str, group: str = "", format: str = "json", user: str = Depends(api_role("viewer")),
                db: Database = Depends(get_db)):
    """Export als JSON (Spalten + Zeilen) oder CSV (`format=csv`), optional auf eine Hostgruppe beschränkt."""
    if kind not in export.KINDS:
        raise HTTPException(status_code=404, detail="Unbekannter Export")
    try:
        header, rows = export.dataset(db, kind, group or None, scheduling.timezone(db))
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    db.audit(user, "export." + ("csv" if format == "csv" else "json"), f"{kind} {group} (API)".strip())
    if format == "csv":
        return _download(export.to_csv(header, rows), f"syschecker-{kind}.csv", "text/csv; charset=utf-8")
    if format != "json":
        raise HTTPException(status_code=400, detail="format: json oder csv")
    return {"kind": kind, "columns": header, "rows": rows}


@router.get("/reports/patch")
def patch_report(month: str = "", group: str = "", format: str = "json", user: str = Depends(api_role("viewer")),
                 db: Database = Depends(get_db)):
    """Patch-Bericht eines Monats (`YYYY-MM`, Standard: Vormonat) als JSON, CSV oder PDF."""
    tz = scheduling.timezone(db)
    month = month or export.previous_month(time.time(), tz)
    try:
        rep = export.patch_report(db, month, tz, group=group or None)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    name = "".join(c if c.isalnum() or c in "-_." else "_" for c in f"patch-bericht-{month}" + (f"-{group}" if group else ""))
    if format == "pdf":
        db.audit(user, "export.patch_report", f"{month} {group} PDF (API)".strip())
        return _download(export.patch_pdf(rep, tz), f"{name}.pdf", "application/pdf")
    if format == "csv":
        db.audit(user, "export.patch_report", f"{month} {group} CSV (API)".strip())
        return _download(export.patch_csv(rep, tz), f"{name}.csv", "text/csv; charset=utf-8")
    if format != "json":
        raise HTTPException(status_code=400, detail="format: json, csv oder pdf")
    return rep


@router.get("/audit")
def audit_log(limit: int = 200, action: str = "", username: str = "", user: str = Depends(api_role("admin")),
              db: Database = Depends(get_db)):
    """Audit-Log (neueste zuerst), optional gefiltert nach Aktion (Präfix, z. B. `job.`) oder Benutzer."""
    sql, params = "SELECT * FROM audit_log WHERE 1 = 1", []
    if action:
        sql += " AND action LIKE ?"
        params.append(action.replace("%", "") + "%")
    if username:
        sql += " AND username = ?"
        params.append(username)
    sql += " ORDER BY id DESC LIMIT ?"
    params.append(max(1, min(limit, 5000)))
    return db.query(sql, tuple(params))


@router.get("/search")
def search(q: str, user: str = Depends(api_role("viewer")), db: Database = Depends(get_db)):
    """Suche über Hosts (Name, FQDN, IP, Machine-ID), IP-/MAC-Adressen, Pakete, Konten, Container und Dienste."""
    q = q.strip()
    if len(q) < 2:
        raise HTTPException(status_code=400, detail="Mindestens 2 Zeichen")
    like = f"%{q}%"
    return {
        "hosts": db.query("SELECT id, hostname, os_pretty, primary_ip FROM hosts WHERE hostname LIKE ? OR fqdn LIKE ? "
                          "OR primary_ip LIKE ? OR machine_id LIKE ? ORDER BY hostname LIMIT 50",
                          (like, like, like, like)),
        "ips": db.query("SELECT a.host_id, h.hostname, a.iface, a.family, a.address, a.prefix, a.mac FROM ip_addresses a "
                        "JOIN hosts h ON h.id = a.host_id WHERE a.address LIKE ? OR a.mac LIKE ? ORDER BY a.address "
                        "LIMIT 100", (like, like)),
        "packages": db.query("SELECT name, COUNT(DISTINCT host_id) AS hosts FROM packages WHERE name LIKE ? "
                             "GROUP BY name ORDER BY name LIMIT 50", (like,)),
        "accounts": db.query("SELECT name, COUNT(*) AS hosts, MAX(admin) AS admin FROM host_users WHERE name LIKE ? "
                             "GROUP BY name ORDER BY name LIMIT 50", (like,)),
        "containers": db.query("SELECT c.name, c.image, c.host_id, h.hostname FROM containers c "
                               "JOIN hosts h ON h.id = c.host_id WHERE c.name LIKE ? OR c.image LIKE ? "
                               "ORDER BY c.name LIMIT 50", (like, like)),
        "services": db.query("SELECT name, COUNT(*) AS hosts FROM services WHERE name LIKE ? GROUP BY name "
                             "ORDER BY name LIMIT 50", (like,)),
    }


@router.get("/summary")
def summary(request: Request, user: str = Depends(api_role("viewer")), db: Database = Depends(get_db)):
    """Kennzahlen wie auf dem Dashboard."""
    from collections import Counter

    from .api import host_status
    settings = request.app.state.settings
    hosts = db.query("SELECT id, os_id, kernel, profile, last_seen, last_report, ping_ok_at, ping_checked_at, "
                     "update_count, security_count, reboot_required, fw_type, fw_active FROM hosts")
    status = Counter(host_status(h, settings.offline_after) for h in hosts)
    one = lambda sql: db.one(sql)["n"]  # noqa: E731
    return {
        "hosts": len(hosts), "online": status.get("online", 0), "offline": status.get("offline", 0),
        "new": status.get("new", 0), "windows_hosts": sum(1 for h in hosts if h["os_id"] == "windows"),
        "security_hosts": sum(1 for h in hosts if h["security_count"]),
        "update_hosts": sum(1 for h in hosts if h["update_count"]),
        "reboot_required": sum(1 for h in hosts if h["reboot_required"]),
        "firewall_inactive": sum(1 for h in hosts if h["fw_type"] is not None and not h["fw_active"]),
        "kernels": len({h["kernel"] for h in hosts if h["kernel"]}),
        "packages": one("SELECT COUNT(DISTINCT name) AS n FROM packages"),
        "containers": one("SELECT COUNT(*) AS n FROM containers"),
        "below_min_version": one("SELECT COUNT(DISTINCT host_id) AS n FROM min_version_hits"),
        "vulnerable_hosts": one("SELECT COUNT(DISTINCT host_id) AS n FROM vuln_hits"),
        "proxmox_vms": one("SELECT COUNT(*) AS n FROM proxmox_vms WHERE template = 0"),
        "jobs_pending": one("SELECT COUNT(*) AS n FROM jobs WHERE status IN ('pending', 'running')"),
        "jobs_failed_24h": one(f"SELECT COUNT(*) AS n FROM jobs WHERE status = 'failed' AND finished_at > "
                               f"{int(time.time()) - 86400}"),
    }
