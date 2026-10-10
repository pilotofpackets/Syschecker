"""Web-Oberfläche: bekannte Sicherheitslücken (Distributionsmeldungen)."""

from __future__ import annotations

from fastapi import APIRouter, Depends, Form, HTTPException, Request
from fastapi.responses import HTMLResponse

from . import vulns
from .db import Database
from .deps import get_db, get_settings, require_web_user, web_role
from .web import redirect, render

router = APIRouter(include_in_schema=False)


@router.get("/vulns", response_class=HTMLResponse)
def vulns_page(request: Request, host: str = "", severity: str = "", user: str = Depends(require_web_user),
               db: Database = Depends(get_db), settings=Depends(get_settings)):
    where, params = "", []
    if host:
        where = "WHERE h.host_id = ?"
        params.append(host)
    rows = db.query(
        "SELECT a.id, a.summary, a.cves, a.severity, a.url, a.published, COUNT(DISTINCT h.host_id) AS hosts, "
        "GROUP_CONCAT(DISTINCT h.source) AS sources, MIN(h.first_seen) AS first_seen "
        f"FROM vuln_hits h JOIN vuln_advisories a ON a.id = h.advisory_id {where} "
        "GROUP BY a.id", tuple(params))
    if severity:
        rows = [r for r in rows if vulns.severity_rank(r["severity"]) >= vulns.severity_rank(severity)]
    rows.sort(key=lambda r: r["published"], reverse=True)                       # neueste zuerst …
    rows.sort(key=lambda r: (-vulns.severity_rank(r["severity"]), -r["hosts"]))  # … innerhalb von Schwere/Hosts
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
    url = url.strip().rstrip("/")
    if url and not url.startswith(("https://", "http://", "file:///")):
        return redirect("/vulns", err="Quelle muss mit https://, http:// oder file:/// beginnen")
    db.set_setting("vuln_enabled", "1" if enabled else "0")
    db.set_setting("vuln_url", url)
    db.audit(user, "vulns.settings", f"{'an' if enabled else 'aus'} {url or 'Standard'}")
    return redirect("/vulns", msg="Gespeichert")
