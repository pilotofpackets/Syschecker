"""Web-Oberfläche: Cronjobs und systemd-Timer."""

from __future__ import annotations

from fastapi import APIRouter, Depends, Form, HTTPException, Request
from fastapi.responses import HTMLResponse

from . import crontab, hostactions
from .db import Database
from .deps import get_db, require_web_user, web_role
from .permissions import require_host
from .web import redirect, render, templates

router = APIRouter(include_in_schema=False)
templates.env.filters["cron"] = crontab.describe

ACTIONS = hostactions.CRON_ACTIONS


@router.get("/cron", response_class=HTMLResponse)
def cron_overview(request: Request, q: str = "", show: str = "", user: str = Depends(require_web_user),
                  db: Database = Depends(get_db)):
    return render(request, "cron.html", groups=cron_groups(db, q, show), q=q, show=show)


def cron_groups(db: Database, q: str = "", show: str = "") -> list[dict]:
    """Cronjobs/Timer aller Hosts; gleiche Einträge auf mehreren Hosts zusammengefasst (Web und API)."""
    sql = ("SELECT c.*, h.hostname FROM host_cron c JOIN hosts h ON h.id = c.host_id "
           "WHERE (c.command LIKE ? OR c.source LIKE ? OR h.hostname LIKE ?)")
    params = [f"%{q}%"] * 3
    if show == "off":
        sql += " AND c.enabled = 0"
    elif show != "all":
        sql += " AND c.kind != 'script'"
    rows = db.query(sql + " ORDER BY h.hostname COLLATE NOCASE, c.kind, c.source, c.line LIMIT 3000", tuple(params))
    # gleiche Einträge auf mehreren Hosts zusammenfassen
    groups: dict = {}
    for r in rows:
        key = (r["kind"], r["source"], r["schedule"], r["command"], r["user"])
        g = groups.setdefault(key, {**r, "hosts": [], "disabled_on": 0})
        g["hosts"].append(r)
        g["disabled_on"] += 0 if r["enabled"] else 1
    return list(groups.values())


@router.post("/hosts/{host_id}/cron/{entry_id}")
def cron_change(host_id: str, entry_id: str, action: str = Form(...), schedule: str = Form(""),
                command: str = Form(""), user: str = Depends(web_role("operator")), db: Database = Depends(get_db)):
    entry = db.one("SELECT * FROM host_cron WHERE host_id = ? AND id = ?", (host_id, entry_id))
    if not entry or action not in ACTIONS:
        raise HTTPException(status_code=404)
    require_host(db, user, host_id)
    try:
        hostactions.cron_change(db, db.get_host(host_id) or {"id": host_id}, entry, action, schedule, command, user)
    except ValueError as e:
        return redirect(f"/hosts/{host_id}?tab=cron", err=str(e))
    return redirect(f"/hosts/{host_id}?tab=cron", msg=f"Job angelegt: {entry['source']} {ACTIONS[action]}")
