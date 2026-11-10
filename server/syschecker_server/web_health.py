"""Web-Oberfläche: Betriebszustand (Speicherplatz, Dienste, Zertifikate, Last/RAM) und Grenzwerte."""

from __future__ import annotations

import json

from fastapi import APIRouter, Depends, Form, HTTPException, Request
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import HTMLResponse

from . import adminops, health, i18n
from .db import Database
from .deps import api_role, get_db, require_web_user, web_role
from .permissions import require_host
from .web import redirect, render

router = APIRouter(include_in_schema=False)
api = APIRouter(prefix="/api/v1", tags=["health"])


@router.get("/health", response_class=HTMLResponse)
def health_page(request: Request, kind: str = "", user: str = Depends(require_web_user),
                db: Database = Depends(get_db)):
    rows = health.fleet_issues(db)
    counts = {k: sum(1 for r in rows if r["kind"] == k) for k in health.KINDS}
    if kind in health.KINDS:
        rows = [r for r in rows if r["kind"] == kind]
    from . import vmbackup
    vm_rows = vmbackup.evaluate(db)
    if kind == "vmbackup":
        rows = []
    return render(request, "health.html", rows=rows, kind=kind, counts=counts, KINDS=health.KINDS, vm_rows=vm_rows)


@router.get("/certs", response_class=HTMLResponse)
def certs_page(request: Request, q: str = "", show: str = "", user: str = Depends(require_web_user),
               db: Database = Depends(get_db)):
    cfg = health.config(db)
    certs = fleet_certs(db, q)
    counts = {"expired": sum(1 for c in certs if c["days"] < 0),
              "soon": sum(1 for c in certs if 0 <= c["days"] <= cfg["cert_warn"]),
              "ok": sum(1 for c in certs if c["days"] > cfg["cert_warn"]),
              "self": sum(1 for c in certs if c.get("issuer") and c.get("issuer") == c.get("subject"))}
    if show == "soon":
        certs = [c for c in certs if c["days"] <= cfg["cert_warn"]]
    elif show == "expired":
        certs = [c for c in certs if c["days"] < 0]
    return render(request, "certs.html", certs=certs, q=q, show=show, counts=counts, cfg=cfg)


def fleet_certs(db: Database, q: str = "") -> list[dict]:
    """Zertifikate aller Hosts (nach Ablaufdatum), optional gefiltert nach Name/Host/Aussteller."""
    certs = health.fleet_certs(db)
    if q:
        ql = q.lower()
        certs = [c for c in certs if ql in (c.get("subject") or "").lower() or ql in c["hostname"].lower()
                 or any(ql in n.lower() for n in c.get("names") or []) or ql in (c.get("issuer") or "").lower()]
    return certs


@router.post("/hosts/{host_id}/health/ignore")
def health_ignore(host_id: str, key: str = Form(...), ignored: str = Form(""),
                  user: str = Depends(web_role("operator")), db: Database = Depends(get_db)):
    if not db.get_host(host_id):
        raise HTTPException(status_code=404)
    require_host(db, user, host_id)
    health.set_ignored(db, host_id, key[:300], bool(ignored), user)
    db.audit(user, "health.ignore" if ignored else "health.unignore", f"{host_id} {key}")
    return redirect(f"/hosts/{host_id}?tab=health", msg="Wird auf diesem Host nicht mehr gemeldet" if ignored
                    else "Wird wieder gemeldet")


@router.get("/settings/health", response_class=HTMLResponse)
def health_settings(request: Request, user: str = Depends(web_role("admin")), db: Database = Depends(get_db)):
    ignores = db.query("SELECT i.*, h.hostname FROM health_ignores i JOIN hosts h ON h.id = i.host_id "
                       "ORDER BY h.hostname COLLATE NOCASE, i.key")
    return render(request, "health_settings.html", cfg=health.config(db), ignores=ignores,
                  eol_rows=adminops.eol_rows(db),
                  eol_sync=(db.get_setting("eol_sync") or "1") == "1", eol_last=int(db.get_setting("eol_last_sync") or 0),
                  eol_error=db.get_setting("eol_sync_error") or "",
                  eol_overrides=json.loads(db.get_setting("eol_overrides") or "{}"))


@router.post("/settings/eol")
async def eol_settings_save(request: Request, user: str = Depends(web_role("admin")), db: Database = Depends(get_db)):
    from . import eol
    form = await request.form()
    try:
        overrides = adminops.parse_eol_overrides(str(form.get("overrides") or ""))
    except ValueError as e:
        return redirect("/settings/health#eol", err=str(e))
    db.set_setting("eol_overrides", json.dumps(overrides))
    db.set_setting("eol_sync", "1" if form.get("eol_sync") else "0")
    msg = "Gespeichert"
    if form.get("sync_now"):
        try:
            msg += f" – {await run_in_threadpool(eol.sync, db)} Einträge von endoflife.date"
        except Exception as e:  # noqa: BLE001
            return redirect("/settings/health#eol", err=f"Abgleich fehlgeschlagen: {e}")
    await run_in_threadpool(health.reevaluate_all, db)
    db.audit(user, "eol.settings", json.dumps(overrides)[:300])
    return redirect("/settings/health#eol", msg=msg)


@router.post("/settings/health")
async def health_settings_save(request: Request, user: str = Depends(web_role("admin")),
                               db: Database = Depends(get_db)):
    try:
        cfg = health.save_config(db, dict(await request.form()))
    except ValueError as e:
        return redirect("/settings/health", err=str(e))
    await run_in_threadpool(health.reevaluate_all, db)       # nicht die Event-Loop blockieren
    db.audit(user, "health.config", json.dumps(cfg)[:500])
    return redirect("/settings/health", msg="Grenzwerte gespeichert – alle Hosts neu bewertet")


@api.get("/health")
def api_fleet_health(kind: str = "", user: str = Depends(api_role("viewer")), db: Database = Depends(get_db)):
    """Betriebszustand aller Hosts wie die Seite Zustand → Betriebszustand: Meldungen (ohne ignorierte), Zähler je
    Art (kinds: disk, unit, cert, resource, patch, eol) und VMs ohne aktuelles Backup."""
    from . import vmbackup
    rows = health.fleet_issues(db)
    counts = {k: sum(1 for r in rows if r["kind"] == k) for k in health.KINDS}
    if kind in health.KINDS:
        rows = [r for r in rows if r["kind"] == kind]
    return {"kinds": i18n.labels(health.KINDS), "counts": counts, "issues": rows, "vm_backup": vmbackup.evaluate(db)}
