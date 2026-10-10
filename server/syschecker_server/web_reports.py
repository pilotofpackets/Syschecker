"""Web-Oberfläche: Berichte und Exporte (CSV, PDF)."""

from __future__ import annotations

import time
from datetime import datetime

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import HTMLResponse, Response

from . import export, groups, scheduling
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
                  schedules=db.query("SELECT * FROM schedules WHERE job_type = 'patch_report' ORDER BY name"))


@router.get("/reports/patch")
def patch_report(request: Request, month: str = "", group: str = "", format: str = "html",
                 user: str = Depends(require_web_user), db: Database = Depends(get_db)):
    tz = scheduling.timezone(db)
    month = month or export.previous_month(time.time(), tz)
    try:
        rep = export.patch_report(db, month, tz, group=group or None)
    except ValueError as e:
        return redirect("/reports", err=str(e))
    name = f"patch-bericht-{month}" + (f"-{group}" if group else "")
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


@router.get("/export/{kind}.csv")
def export_csv(kind: str, group: str = "", user: str = Depends(require_web_user), db: Database = Depends(get_db)):
    if kind not in export.KINDS:
        raise HTTPException(status_code=404)
    try:
        header, rows = export.dataset(db, kind, group or None, scheduling.timezone(db))
    except ValueError as e:
        return redirect("/reports", err=str(e))
    db.audit(user, "export.csv", f"{kind} {group}".strip())
    suffix = "".join(c if c.isalnum() or c in "-_" else "_" for c in group)
    return _download(export.to_csv(header, rows), f"syschecker-{kind}{'-' + suffix if suffix else ''}-{_stamp(db)}.csv",
                     "text/csv; charset=utf-8")
