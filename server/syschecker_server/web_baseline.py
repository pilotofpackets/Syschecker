"""Web-Oberfläche: Sicherheits-Grundcheck (Punktzahl je Host, Ausnahmen, abgeschaltete Prüfungen)."""

from __future__ import annotations

from fastapi import APIRouter, Depends, Form, HTTPException, Request
from fastapi.responses import HTMLResponse

from . import adminops, baseline, groups, hostactions
from .db import Database
from .deps import get_db, require_web_user, web_role
from .permissions import require_host
from .web import redirect, render

router = APIRouter(include_in_schema=False)


@router.get("/baseline", response_class=HTMLResponse)
def baseline_page(request: Request, group: str = "", user: str = Depends(require_web_user),
                  db: Database = Depends(get_db)):
    data = baseline_overview(db, group)
    # Prüfungen nach Thema, mit verständlichem Titel, Begründung und für welche Systeme sie gelten
    topics = {k: {"icon": v[0], "title": v[1], "checks": []} for k, v in baseline.TOPICS.items()}
    for cid in baseline.ALL_CHECKS:
        topic, title, why = baseline.plain(cid)
        st = data["stats"][cid]
        topics[topic]["checks"].append({"id": cid, "title": title, "why": why, "systems": baseline.systems(cid),
                                        "fail": st["fail"] or 0, "partial": st["partial"] or 0,
                                        "off": cid in data["off"], "weight": baseline.ALL_CHECKS[cid][1]})
    open_checks = sum(1 for t in topics.values() for c in t["checks"] if (c["fail"] or c["partial"]) and not c["off"])
    return render(request, "baseline.html", CHECKS=baseline.ALL_CHECKS, group=group, host_groups=groups.list_groups(db),
                  topics=list(topics.values()), open_checks=open_checks, plain=baseline.plain, **data)


def baseline_overview(db: Database, group: str = "") -> dict:
    """Grundcheck der Flotte (optional einer Hostgruppe): Punktzahlen, Verstöße je Prüfung, Ausnahmen."""
    ids = None
    if group:
        g = groups.get_group(db, group)
        ids = {h["id"] for h in groups.members(db, g)} if g else set()
    rows = baseline.fleet(db, ids)
    scored = [r["baseline_score"] for r in rows if r["baseline_score"] is not None]
    stats = {cid: db.one("SELECT SUM(status = 'fail') AS fail, SUM(status = 'partial') AS partial FROM host_baseline "
                         "b WHERE check_id = ? AND NOT EXISTS (SELECT 1 FROM baseline_exceptions e WHERE "
                         "e.host_id = b.host_id AND e.check_id = b.check_id)", (cid,)) for cid in baseline.ALL_CHECKS}
    exceptions = db.query("SELECT e.*, h.hostname FROM baseline_exceptions e JOIN hosts h ON h.id = e.host_id "
                          "ORDER BY h.hostname COLLATE NOCASE")
    return {"rows": rows, "avg": round(sum(scored) / len(scored)) if scored else None, "off": baseline.disabled(db),
            "stats": stats, "exceptions": exceptions}


@router.post("/baseline/settings")
async def baseline_settings(request: Request, user: str = Depends(web_role("admin")), db: Database = Depends(get_db)):
    form = await request.form()
    adminops.set_baseline_disabled(db, user, set(form.getlist("enabled")))
    return redirect("/baseline", msg="Gespeichert")


@router.post("/hosts/{host_id}/baseline/exception")
def baseline_exception(host_id: str, check_id: str = Form(...), reason: str = Form(""), remove: str = Form(""),
                       user: str = Depends(web_role("operator")), db: Database = Depends(get_db)):
    host = db.get_host(host_id)
    if not host or check_id not in baseline.ALL_CHECKS:
        raise HTTPException(status_code=404)
    require_host(db, user, host_id)
    try:
        hostactions.baseline_exception(db, host, check_id, reason, bool(remove), user)
    except ValueError as e:
        return redirect(f"/hosts/{host_id}", err=str(e))
    return redirect(f"/hosts/{host_id}", msg="Ausnahme entfernt" if remove else "Ausnahme eingetragen")
