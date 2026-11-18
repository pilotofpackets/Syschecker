"""Web-Oberfläche: bekannte Sicherheitslücken (Distributionsmeldungen)."""

from __future__ import annotations

from fastapi import APIRouter, Depends, Form, HTTPException, Request
from fastapi.responses import HTMLResponse

from . import adminops, vulns
from .db import Database
from .deps import get_db, get_settings, require_web_user, web_role
from .web import redirect, render

router = APIRouter(include_in_schema=False)


SEVERITY_PLAIN = {"critical": ("kritisch", "crit"), "high": ("hoch", "crit"), "important": ("hoch", "crit"),
                  "moderate": ("mittel", "warn"), "medium": ("mittel", "warn"), "low": ("gering", ""),
                  "negligible": ("gering", "")}
FIX_PLAIN = {"update": "Update installieren", "reboot": "neu starten", "cleanup": "alten Kernel entfernen",
             "none": "abwarten – noch kein Update"}


@router.get("/vulns", response_class=HTMLResponse)
def vulns_page(request: Request, host: str = "", severity: str = "", show: str = "",
               user: str = Depends(require_web_user), db: Database = Depends(get_db), settings=Depends(get_settings)):
    rows = adminops.vuln_advisories(db, host, severity)
    hosts = db.list_hosts()
    # je Host und Meldung: behebbar (Update/Neustart/altes Paket) oder noch kein Update verfügbar
    states: dict = {}
    for h in hosts:
        if h.get("vuln_count"):
            hits = db.query("SELECT * FROM vuln_hits WHERE host_id = ?", (h["id"],))
            for g in vulns.fix_states(db, h, vulns.group_hits(hits)):
                states[(h["id"], g["id"])] = g["fix"]
    for a in rows:
        for hh in a["host_list"]:
            hh["fix"] = states.get((hh["id"], a["id"]), "update")
        a["fix"] = min((hh["fix"] for hh in a["host_list"]), key=vulns.FIX_ORDER.get, default="none")
    rows.sort(key=lambda a: a["fix"] == "none")          # behebbare zuerst, Reihenfolge sonst wie gehabt
    counts = {"all": len(rows), "fixable": sum(1 for a in rows if a["fix"] != "none"),
              "waiting": sum(1 for a in rows if a["fix"] == "none"),
              "hosts": len({h["id"] for a in rows for h in a["host_list"]})}
    if show == "fixable":
        rows = [a for a in rows if a["fix"] != "none"]
    elif show == "waiting":
        rows = [a for a in rows if a["fix"] == "none"]
    for a in rows:
        a["sev_plain"] = SEVERITY_PLAIN.get((a.get("severity") or "").lower(), (a.get("severity") or "", ""))
    uncovered = [h for h in hosts if not vulns.covered(h)]
    return render(request, "vulns.html", advisories=rows, hosts=hosts, uncovered=uncovered, host_filter=host,
                  show=show, counts=counts, FIX_PLAIN=FIX_PLAIN,
                  severity=severity, sync=db.query("SELECT * FROM vuln_sync ORDER BY bucket"),
                  cfg=vulns.config(db, settings), running=vulns.running(db),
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
