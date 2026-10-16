"""Web-Oberfläche: bekannte Sicherheitslücken (Distributionsmeldungen)."""

from __future__ import annotations

from fastapi import APIRouter, Depends, Form, HTTPException, Request
from fastapi.responses import HTMLResponse

from . import adminops, vulns
from .db import Database
from .deps import get_db, get_settings, require_web_user, web_role
from .web import redirect, render

router = APIRouter(include_in_schema=False)


@router.get("/vulns", response_class=HTMLResponse)
def vulns_page(request: Request, host: str = "", severity: str = "", user: str = Depends(require_web_user),
               db: Database = Depends(get_db), settings=Depends(get_settings)):
    rows = adminops.vuln_advisories(db, host, severity)
    hosts = db.list_hosts()
    uncovered = [h for h in hosts if not vulns.ecosystems_for(h)]
    return render(request, "vulns.html", advisories=rows, hosts=hosts, uncovered=uncovered, host_filter=host,
                  severity=severity, sync=db.query("SELECT * FROM vuln_sync ORDER BY bucket"),
                  cfg=vulns.config(db, settings), running=vulns.running(),
                  needed=vulns.needed_buckets(db), known=db.one("SELECT COUNT(*) AS n FROM vuln_advisories")["n"])


@router.get("/vulns/{advisory_id}", response_class=HTMLResponse)
def vuln_detail(request: Request, advisory_id: str, user: str = Depends(require_web_user),
                db: Database = Depends(get_db)):
    adv = db.one("SELECT * FROM vuln_advisories WHERE id = ?", (advisory_id,))
    if not adv:
        raise HTTPException(status_code=404, detail="Sicherheitsmeldung nicht gefunden")
    hits = db.query("SELECT v.*, h.hostname FROM vuln_hits v JOIN hosts h ON h.id = v.host_id "
                    "WHERE v.advisory_id = ? ORDER BY h.hostname, v.package", (advisory_id,))
    return render(request, "vuln.html", adv=adv, hits=hits, advisory_id=advisory_id)


@router.post("/vulns/sync")
def vulns_sync(request: Request, user: str = Depends(web_role("operator")), db: Database = Depends(get_db),
               settings=Depends(get_settings)):
    started = vulns.start_background(db, settings, request.app.state.notifier)
    db.audit(user, "vulns.sync", "")
    return redirect("/vulns", msg="Abgleich gestartet – der erste Lauf kann einige Minuten dauern"
                    if started else "Abgleich läuft bereits")


@router.post("/vulns/settings")
def vulns_settings(enabled: str = Form(""), url: str = Form(""), user: str = Depends(web_role("admin")),
                   db: Database = Depends(get_db)):
    try:
        adminops.save_vuln_settings(db, user, bool(enabled), url)
    except ValueError as e:
        return redirect("/vulns", err=str(e))
    return redirect("/vulns", msg="Gespeichert")
