"""Web-Oberfläche: Berichte und Exporte (CSV, PDF)."""

from __future__ import annotations

import time
from datetime import datetime

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import HTMLResponse, Response

from . import export, groups, scheduling, usertz
from .db import Database
from .deps import get_db, require_web_user
from .web import redirect, render

router = APIRouter(include_in_schema=False)


def _download(data: bytes, filename: str, mime: str) -> Response:
    return Response(data, media_type=mime, headers={"Content-Disposition": f'attachment; filename="{filename}"',
                                                    "Cache-Control": "no-store"})


def _stamp(db: Database) -> str:
    return f"{datetime.now(scheduling.timezone(db)):%Y-%m-%d}"


@router.get("/reports", response_class=HTMLResponse)
def reports(request: Request, user: str = Depends(require_web_user), db: Database = Depends(get_db)):
    tz = scheduling.timezone(db)
    now = time.time()
    months = []
    local = datetime.fromtimestamp(now, tz)
    y, m = local.year, local.month
    for _ in range(13):
        months.append(f"{y}-{m:02d}")
        y, m = (y, m - 1) if m > 1 else (y - 1, 12)
    return render(request, "reports.html", kinds=export.KINDS, months=months,
                  default_month=export.previous_month(now, tz), host_groups=groups.list_groups(db),
                  schedules=db.query("SELECT * FROM schedules WHERE job_type = 'patch_report' ORDER BY name"),
                  backup_schedules=db.query("SELECT * FROM schedules WHERE job_type = 'backup_report' ORDER BY name"))


@router.get("/reports/backup")
def backup_report(month: str = "", format: str = "pdf", user: str = Depends(require_web_user),
                  db: Database = Depends(get_db)):
    """Sicherungsbericht eines Monats als PDF oder JSON (Stand der VMs bei Erstellung)."""
    from . import backupreport
    tz = scheduling.timezone(db)
    month = month or export.previous_month(time.time(), tz)
    try:
        rep = backupreport.report(db, month, tz)
    except ValueError as e:
        return redirect("/reports", err=str(e))
    db.audit(user, "export.backup_report", f"{month} {format.upper()}")
    if format == "json":
        return _json_download(rep, f"sicherungsbericht-{month}.json")
    if format != "pdf":
        raise HTTPException(status_code=404)
    return _download(backupreport.pdf(rep, tz), f"sicherungsbericht-{month}.pdf", "application/pdf")


@router.get("/reports/patch")
def patch_report(request: Request, month: str = "", group: str = "", format: str = "html", role: str = "",
                 user: str = Depends(require_web_user), db: Database = Depends(get_db)):
    tz = scheduling.timezone(db)
    month = month or export.previous_month(time.time(), tz)
    try:
        rep = export.patch_report(db, month, tz, group=group or None, role=role)
    except ValueError as e:
        return redirect("/reports", err=str(e))
    name = f"patch-bericht-{month}" + (f"-{group}" if group else "") + (f"-{role}" if role else "")
    name = "".join(c if c.isalnum() or c in "-_." else "_" for c in name)
    if format == "pdf":
        db.audit(user, "export.patch_report", f"{month} {group} PDF".strip())
        return _download(export.patch_pdf(rep, tz), f"{name}.pdf", "application/pdf")
    if format == "csv":
        db.audit(user, "export.patch_report", f"{month} {group} CSV".strip())
        return _download(export.patch_csv(rep, tz), f"{name}.csv", "text/csv; charset=utf-8")
    if format != "html":
        raise HTTPException(status_code=404)
    return render(request, "patch_report.html", rep=rep, STATUS_COLOR=export.STATUS_COLOR)


def _json_download(data, filename: str) -> Response:
    import json
    return _download(json.dumps(data, ensure_ascii=False, indent=1, default=str).encode("utf-8"), filename,
                     "application/json; charset=utf-8")


@router.get("/export/{kind}.{fmt}")
def export_file(request: Request, kind: str, fmt: str, group: str = "", q: str = "", role: str = "", filter: str = "",
                user: str = Depends(require_web_user), db: Database = Depends(get_db)):
    """Exporte als CSV oder JSON. kind = hosts, updates, packages, … oder summary (Kennzahlen der Übersicht);
    q = nur Zeilen mit diesem Text (wie das Filterfeld); role = server oder client (Seiten Server bzw. Clients)."""
    if fmt not in ("csv", "json") or (kind not in export.KINDS and kind != "summary"):
        raise HTTPException(status_code=404)
    stamp = _stamp(db)
    if kind == "summary":
        data = export.summary(db, request.app.state.settings.offline_after)
        db.audit(user, f"export.{fmt}", "summary")
        if fmt == "json":
            return _json_download(data, f"syschecker-kennzahlen-{stamp}.json")
        return _download(export.to_csv(["Kennzahl", "Schlüssel", "Wert"],
                                       [[export.SUMMARY_LABELS.get(k, k), k, v] for k, v in data.items()]),
                         f"syschecker-kennzahlen-{stamp}.csv", "text/csv; charset=utf-8")
    try:
        host_ids = None
        if role == "client" and filter:                       # Filterknopf der Clients-Seite (verbunden, verwaist …)
            from .web_clients import client_list
            host_ids = [h["id"] for h in client_list(db, request.app.state.settings.offline_after, filter)]
        header, rows = export.dataset(db, kind, group or None, usertz.of(request), host_ids=host_ids,
                                      q=q.strip(), role=role)
    except ValueError as e:
        return redirect("/reports", err=str(e))
    db.audit(user, f"export.{fmt}", f"{kind} {group} {role} {q}".strip())
    suffix = "".join(c if c.isalnum() or c in "-_" else "_" for c in "-".join(x for x in (role, group) if x))
    name = f"syschecker-{kind}{'-' + suffix if suffix else ''}-{stamp}"
    if fmt == "json":
        return _json_download([dict(zip(header, r)) for r in rows], name + ".json")
    return _download(export.to_csv(header, rows), name + ".csv", "text/csv; charset=utf-8")


@router.get("/hosts/{host_id}/export.json")
def host_export_json(host_id: str, user: str = Depends(require_web_user), db: Database = Depends(get_db)):
    """Alle Daten eines Hosts als ein JSON-Dokument."""
    try:
        data = export.host_detail(db, host_id, admin=(current_user_role(db, user) == "admin"))
    except ValueError:
        raise HTTPException(status_code=404)
    db.audit(user, "export.host", data["host"].get("hostname", host_id))
    return _json_download(data, f"syschecker-{data['host'].get('hostname', host_id)}-{_stamp(db)}.json")


@router.get("/hosts/{host_id}/export/{kind}.{fmt}")
def host_export_part(request: Request, host_id: str, kind: str, fmt: str, user: str = Depends(require_web_user),
                     db: Database = Depends(get_db)):
    """Ein Bereich eines Hosts (Pakete, Updates, Dienste, Konten, Netzwerk, …) als CSV oder JSON."""
    host = db.get_host(host_id)
    if not host or kind not in export.KINDS or fmt not in ("csv", "json"):
        raise HTTPException(status_code=404)
    header, rows = export.dataset(db, kind, None, usertz.of(request), host_ids=[host_id])
    db.audit(user, f"export.{fmt}", f"{kind} {host['hostname']}")
    name = f"syschecker-{host['hostname']}-{kind}-{_stamp(db)}"
    if fmt == "json":
        return _json_download([dict(zip(header, r)) for r in rows], name + ".json")
    return _download(export.to_csv(header, rows), name + ".csv", "text/csv; charset=utf-8")


def current_user_role(db: Database, username: str) -> str:
    u = db.get_user(username) if hasattr(db, "get_user") else None
    return (u or {}).get("role", "")
