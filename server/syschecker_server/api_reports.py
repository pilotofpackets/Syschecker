"""REST-API: Berichte und Exporte, Patch-Bericht, Audit-Log, Suche, Übersicht (Dashboard)."""

from __future__ import annotations

import time

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import Response

from . import export, i18n, scheduling, usertz
from .db import Database
from .deps import api_role, api_user, get_db

router = APIRouter(prefix="/api/v1", tags=["reports"])


def _download(data: bytes, filename: str, mime: str) -> Response:
    return Response(data, media_type=mime, headers={"Content-Disposition": f'attachment; filename="{filename}"',
                                                    "Cache-Control": "no-store"})


@router.get("/exports")
def export_kinds(user: str = Depends(api_role("viewer"))):
    """Verfügbare Exporte (Kennung -> Beschreibung)."""
    return i18n.labels(export.KINDS)


@router.get("/exports/{kind}")
def export_data(request: Request, kind: str, group: str = "", host_id: str = "", q: str = "", role: str = "",
                format: str = "json", user: str = Depends(api_role("viewer")), db: Database = Depends(get_db)):
    """Export als JSON (Spalten + Zeilen) oder CSV (`format=csv`), optional nur eine Hostgruppe (`group`),
    ein Host (`host_id`), nur Server bzw. Clients (`role=server|client`) oder Zeilen mit einem Suchtext (`q`)."""
    if kind not in export.KINDS:
        raise HTTPException(status_code=404, detail="Unbekannter Export")
    try:
        header, rows = export.dataset(db, kind, group or None, usertz.of(request),
                                      host_ids=[host_id] if host_id else None, q=q.strip(), role=role)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    db.audit(user, "export." + ("csv" if format == "csv" else "json"), f"{kind} {group} (API)".strip())
    if format == "csv":
        return _download(export.to_csv(header, rows), f"syschecker-{kind}.csv", "text/csv; charset=utf-8")
    if format != "json":
        raise HTTPException(status_code=400, detail="format: json oder csv")
    return {"kind": kind, "columns": header, "rows": rows}


@router.get("/reports/patch")
def patch_report(month: str = "", group: str = "", format: str = "json", role: str = "",
                 user: str = Depends(api_role("viewer")), db: Database = Depends(get_db)):
    """Patch-Bericht eines Monats (`YYYY-MM`, Standard: Vormonat) als JSON, CSV oder PDF; `role` = server oder
    client (leer = beide, getrennt ausgewiesen in `by_role`)."""
    tz = scheduling.timezone(db)
    month = month or export.previous_month(time.time(), tz)
    try:
        rep = export.patch_report(db, month, tz, group=group or None, role=role)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    name = "".join(c if c.isalnum() or c in "-_." else "_" for c in f"patch-bericht-{month}" + (f"-{group}" if group else "")
                   + (f"-{role}" if role else ""))
    if format == "pdf":
        db.audit(user, "export.patch_report", f"{month} {group} PDF (API)".strip())
        return _download(export.patch_pdf(rep, tz), f"{name}.pdf", "application/pdf")
    if format == "csv":
        db.audit(user, "export.patch_report", f"{month} {group} CSV (API)".strip())
        return _download(export.patch_csv(rep, tz), f"{name}.csv", "text/csv; charset=utf-8")
    if format != "json":
        raise HTTPException(status_code=400, detail="format: json, csv oder pdf")
    return rep


@router.get("/reports/backup")
def backup_report(month: str = "", format: str = "json", user: str = Depends(api_role("viewer")),
                  db: Database = Depends(get_db)):
    """Sicherungsbericht eines Monats (`YYYY-MM`, Standard: Vormonat) als JSON oder PDF: Bewertung jeder VM nach der
    3-2-1-Regel (Stand bei Erstellung), Sicherungsläufe, Prüfungen am Ziel und Wiederherstellungstests im Monat."""
    from . import backupreport
    tz = scheduling.timezone(db)
    month = month or export.previous_month(time.time(), tz)
    try:
        rep = backupreport.report(db, month, tz)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    if format == "pdf":
        db.audit(user, "export.backup_report", f"{month} PDF (API)")
        return _download(backupreport.pdf(rep, tz), f"sicherungsbericht-{month}.pdf", "application/pdf")
    if format != "json":
        raise HTTPException(status_code=400, detail="format: json oder pdf")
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
    """Kennzahlen wie auf Übersicht und Dashboard."""
    return export.summary(db, request.app.state.settings.offline_after)


@router.get("/hosts/{host_id}/export")
def host_export(host_id: str, who: dict = Depends(api_user), db: Database = Depends(get_db)):
    """Alle Daten eines Hosts in einem Dokument (Pakete, Updates, Dienste, Konten, Netzwerk, Container, Cron,
    Lücken, Zustand, Jobs, Bauplan, Proxmox-VM). Geheimnisse nur für Admins."""
    try:
        data = export.host_detail(db, host_id, admin=(who["role"] == "admin"))
    except ValueError:
        raise HTTPException(status_code=404, detail="Host nicht gefunden")
    db.audit(who["username"], "export.host", f"{data['host'].get('hostname', host_id)} (API)")
    return data
