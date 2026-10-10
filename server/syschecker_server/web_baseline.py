"""Web-Oberfläche: Sicherheits-Grundcheck (Punktzahl je Host, Ausnahmen, abgeschaltete Prüfungen)."""

from __future__ import annotations

import json

from fastapi import APIRouter, Depends, Form, HTTPException, Request
from fastapi.responses import HTMLResponse

from . import baseline, groups
from .db import Database, now
from .deps import get_db, require_web_user, web_role
from .permissions import require_host
from .web import redirect, render

router = APIRouter(include_in_schema=False)


@router.get("/baseline", response_class=HTMLResponse)
def baseline_page(request: Request, group: str = "", user: str = Depends(require_web_user),
                  db: Database = Depends(get_db)):
    ids = None
    if group:
        g = groups.get_group(db, group)
        ids = {h["id"] for h in groups.members(db, g)} if g else set()
    rows = baseline.fleet(db, ids)
    scored = [r["baseline_score"] for r in rows if r["baseline_score"] is not None]
    off = baseline.disabled(db)
    stats = {cid: db.one("SELECT SUM(status = 'fail') AS fail, SUM(status = 'partial') AS partial FROM host_baseline "
                         "b WHERE check_id = ? AND NOT EXISTS (SELECT 1 FROM baseline_exceptions e WHERE "
                         "e.host_id = b.host_id AND e.check_id = b.check_id)", (cid,)) for cid in baseline.CHECKS}
    exceptions = db.query("SELECT e.*, h.hostname FROM baseline_exceptions e JOIN hosts h ON h.id = e.host_id "
                          "ORDER BY h.hostname COLLATE NOCASE")
    return render(request, "baseline.html", rows=rows, avg=round(sum(scored) / len(scored)) if scored else None,
                  CHECKS=baseline.CHECKS, off=off, stats=stats, exceptions=exceptions, group=group,
                  host_groups=groups.list_groups(db))


@router.post("/baseline/settings")
async def baseline_settings(request: Request, user: str = Depends(web_role("admin")), db: Database = Depends(get_db)):
    form = await request.form()
    enabled = set(form.getlist("enabled"))
    off = sorted(c for c in baseline.CHECKS if c not in enabled)
    db.set_setting("baseline_disabled", json.dumps(off))
    for h in db.query("SELECT id FROM hosts WHERE last_report IS NOT NULL"):
        host = db.get_host(h["id"])
        db.execute("UPDATE hosts SET baseline_score = ? WHERE id = ?", (baseline.evaluate(db, host)["score"], h["id"]))
    db.audit(user, "baseline.settings", "abgeschaltet: " + (", ".join(off) or "keine"))
    return redirect("/baseline", msg="Gespeichert")


@router.post("/hosts/{host_id}/baseline/exception")
def baseline_exception(host_id: str, check_id: str = Form(...), reason: str = Form(""), remove: str = Form(""),
                       user: str = Depends(web_role("operator")), db: Database = Depends(get_db)):
    host = db.get_host(host_id)
    if not host or check_id not in baseline.CHECKS:
        raise HTTPException(status_code=404)
    require_host(db, user, host_id)
    if remove:
        db.execute("DELETE FROM baseline_exceptions WHERE host_id = ? AND check_id = ?", (host_id, check_id))
    else:
        if not reason.strip():
            return redirect(f"/hosts/{host_id}", err="Für eine Ausnahme bitte eine Begründung angeben")
        db.execute("INSERT OR REPLACE INTO baseline_exceptions(host_id, check_id, reason, created_by, created_at) "
                   "VALUES(?, ?, ?, ?, ?)", (host_id, check_id, reason.strip()[:300], user, now()))
    db.execute("UPDATE hosts SET baseline_score = ? WHERE id = ?", (baseline.evaluate(db, host)["score"], host_id))
    db.audit(user, "baseline.exception" + ("_remove" if remove else ""),
             f"{host['hostname']}: {check_id} {reason.strip()[:200]}")
    return redirect(f"/hosts/{host_id}", msg="Ausnahme entfernt" if remove else "Ausnahme eingetragen")
