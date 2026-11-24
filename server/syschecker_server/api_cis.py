"""REST-API: CIS-Abgleich (OpenSCAP mit den CIS-Profilen von ComplianceAsCode) – siehe cis.py und docs/cis.md."""

from __future__ import annotations

import os
import shutil
import tempfile
import threading
from typing import Any

from fastapi import APIRouter, Body, Depends, HTTPException, Request
from fastapi.responses import Response

from . import cis, export
from .db import Database
from .deps import api_role, get_db, require_agent
from .permissions import require_host

router = APIRouter(prefix="/api/v1", tags=["cis"])


def _host(db: Database, host_id: str) -> dict:
    host = db.get_host(host_id)
    if not host:
        raise HTTPException(status_code=404, detail="Host nicht gefunden")
    return host


def host_view(db: Database, host: dict) -> dict:
    """Stand eines Hosts: Ergebnis mit Regeln, Ziel-Profil bzw. Grund, warum kein Abgleich geht, Verlauf."""
    product, profile, reason = cis.eligibility(db, host)
    out = cis.host_summary(db, host["id"], with_rules=True)
    job = db.one("SELECT id, status FROM jobs WHERE host_id = ? AND type = 'cis_scan' AND status IN "
                 "('pending', 'running') ORDER BY id DESC LIMIT 1", (host["id"],))
    out.update(eligible=not reason, reason=reason, target_product=product, target_profile=profile,
               target_profile_name=cis.PROFILE_NAMES.get(profile, profile), job=job,
               history=cis.history(db, host["id"]))
    return out


# --------------------------------------------------------------------------
# Lesen
# --------------------------------------------------------------------------

@router.get("/cis")
def cis_overview(user: str = Depends(api_role("viewer")), db: Database = Depends(get_db)):
    """Flotte: je Linux-Host Erfüllungsgrad (``score`` in %, Ausnahmen zählen nicht), Profil, letzter Abgleich bzw.
    ``reason``, warum keiner möglich ist; ``top_failing`` = Regeln, die auf den meisten Hosts nicht erfüllt sind;
    ``content`` = geladener Prüfinhalt je System."""
    hosts = cis.fleet(db)
    scores = [h["score"] for h in hosts if h.get("score") is not None]
    return {"average": round(sum(scores) / len(scores), 1) if scores else None, "hosts": hosts,
            "top_failing": cis.top_failing(db), "content": cis.content(db), "config": cis.config(db)}


@router.get("/hosts/{host_id}/cis")
def cis_host(host_id: str, user: str = Depends(api_role("viewer")), db: Database = Depends(get_db)):
    """Ergebnis des letzten CIS-Abgleichs eines Hosts mit allen Regeln (``result`` pass | fail | notapplicable |
    notchecked | error …, ``cis`` = Nummer(n) im Benchmark, ``excepted``) und dem Verlauf."""
    return host_view(db, _host(db, host_id))


@router.get("/cis/rules/{product}/{rule}")
def cis_rule(product: str, rule: str, user: str = Depends(api_role("viewer")), db: Database = Depends(get_db)):
    """Regel im Detail: Beschreibung, Begründung, CIS-Nummer, Schwere und Behebungs-Skript (``fix``, Shell, aus
    ComplianceAsCode – erst prüfen, dann von Hand ausführen; syschecker führt es nicht aus)."""
    r = cis.rule_detail(db, product, rule)
    if not r:
        raise HTTPException(status_code=404, detail="Regel nicht im geladenen Prüfinhalt")
    return r


@router.get("/hosts/{host_id}/cis.csv")
def cis_host_csv(host_id: str, user: str = Depends(api_role("viewer")), db: Database = Depends(get_db)):
    host = _host(db, host_id)
    rows = cis.csv_rows(db, host_id)
    return Response(export.to_csv(rows[0], rows[1:]), media_type="text/csv; charset=utf-8",
                    headers={"Content-Disposition": f'attachment; filename="cis-{host["hostname"]}.csv"',
                             "Cache-Control": "no-store"})


@router.get("/cis.csv")
def cis_fleet_csv(user: str = Depends(api_role("viewer")), db: Database = Depends(get_db)):
    """Alle Regeln aller geprüften Hosts als Tabelle (Semikolon, Excel) – für Audits."""
    rows = cis.csv_rows(db)
    return Response(export.to_csv(rows[0], rows[1:]), media_type="text/csv; charset=utf-8",
                    headers={"Content-Disposition": 'attachment; filename="cis-abgleich.csv"', "Cache-Control": "no-store"})


# --------------------------------------------------------------------------
# Auslösen und Ausnahmen
# --------------------------------------------------------------------------

@router.post("/hosts/{host_id}/cis/scan")
def cis_scan(host_id: str, user: str = Depends(api_role("operator")), db: Database = Depends(get_db)):
    """CIS-Abgleich starten (Job ``cis_scan``): installiert bei Bedarf openscap-scanner, prüft nur. 409 mit Grund,
    wenn der Host nicht geht (Proxmox-Node, System nicht unterstützt, Prüfinhalt fehlt)."""
    host = _host(db, host_id)
    require_host(db, user, host_id)
    try:
        return {"job_id": cis.start_scan(db, host, user)}
    except ValueError as e:
        raise HTTPException(status_code=409, detail=str(e))


@router.post("/cis/scan-all")
def cis_scan_all(user: str = Depends(api_role("operator")), db: Database = Depends(get_db)):
    """Alle Linux-Hosts prüfen, die gehen und erreichbar sind (nicht doppelt; nie Proxmox-Nodes)."""
    return {"started": scan_all(db, user)}


def scan_all(db: Database, user: str) -> int:
    import time
    from .permissions import may_operate
    started = 0
    for h in cis.fleet(db):
        if not h["eligible"] or not may_operate(db, user, h["host_id"]):
            continue
        host = db.get_host(h["host_id"])
        if not host or not host.get("last_seen") or time.time() - host["last_seen"] > 3 * 86400:
            continue                                  # seit Tagen nicht gemeldet – Job bliebe nur liegen
        try:
            cis.start_scan(db, host, user)
            started += 1
        except ValueError:
            continue
    return started


@router.put("/hosts/{host_id}/cis/exceptions/{rule}")
def cis_exception_set(host_id: str, rule: str, body: dict[str, Any] = Body(...),
                      user: str = Depends(api_role("operator")), db: Database = Depends(get_db)):
    """Ausnahme für eine Regel auf diesem Host (``reason`` Pflicht) – zählt dann nicht mehr."""
    _host(db, host_id)
    require_host(db, user, host_id)
    try:
        cis.set_exception(db, host_id, rule, str(body.get("reason") or ""), user)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    return {"ok": True}


@router.delete("/hosts/{host_id}/cis/exceptions/{rule}")
def cis_exception_remove(host_id: str, rule: str, user: str = Depends(api_role("operator")),
                         db: Database = Depends(get_db)):
    _host(db, host_id)
    require_host(db, user, host_id)
    if not cis.remove_exception(db, host_id, rule, user):
        raise HTTPException(status_code=404, detail="Keine Ausnahme für diese Regel")
    return {"ok": True}


@router.get("/cis/exceptions")
def cis_global_exceptions(user: str = Depends(api_role("viewer")), db: Database = Depends(get_db)):
    """Ausnahmen für alle Hosts (z. B. „AIDE setzen wir nicht ein“)."""
    return cis.global_exceptions(db)


@router.put("/cis/exceptions/{rule}")
def cis_global_exception_set(rule: str, body: dict[str, Any] = Body(...), user: str = Depends(api_role("admin")),
                             db: Database = Depends(get_db)):
    try:
        cis.set_exception(db, "", rule, str(body.get("reason") or ""), user)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    return {"ok": True}


@router.delete("/cis/exceptions/{rule}")
def cis_global_exception_remove(rule: str, user: str = Depends(api_role("admin")), db: Database = Depends(get_db)):
    if not cis.remove_exception(db, "", rule, user):
        raise HTTPException(status_code=404, detail="Keine Ausnahme für diese Regel")
    return {"ok": True}


# --------------------------------------------------------------------------
# Einstellungen und Prüfinhalt (Admin)
# --------------------------------------------------------------------------

@router.get("/settings/cis")
def cis_settings(user: str = Depends(api_role("viewer")), db: Database = Depends(get_db)):
    """``level`` 1|2, ``workstation_for_clients`` (Clients mit dem Workstation-Profil), ``auto`` + ``interval_days``
    + ``hour`` (Zeitplan), ``version`` und ``url`` des ComplianceAsCode-Releases; dazu der geladene Inhalt."""
    return dict(cis.config(db), content=cis.content(db))


@router.put("/settings/cis")
def cis_settings_save(body: dict[str, Any] = Body(...), user: str = Depends(api_role("admin")),
                      db: Database = Depends(get_db)):
    cur = cis.config(db)
    merged = {**cur, **{k: body[k] for k in cis.DEFAULTS if k in body}}
    try:
        cfg = cis.save_config(db, int(merged["level"]), bool(merged["workstation_for_clients"]), bool(merged["auto"]),
                              int(merged["interval_days"]), int(merged["hour"]), str(merged["version"]),
                              str(merged["url"]))
    except (TypeError, ValueError) as e:
        raise HTTPException(status_code=400, detail=str(e))
    db.audit(user, "cis.settings", f"Level {cfg['level']}, alle {cfg['interval_days']} Tage, Inhalt {cfg['version']}")
    return cfg


def start_download(db: Database, user: str) -> None:
    if cis._lock.locked():
        raise ValueError("Der Prüfinhalt wird gerade geladen")

    def work():
        try:
            cis.download_and_import(db, user)
        except Exception:  # noqa: BLE001 - steht im Protokoll der Server-Aufgabe
            cis.log.exception("CIS-Prüfinhalt laden")
    threading.Thread(target=work, name="cis-content", daemon=True).start()


@router.post("/cis/content/download")
def cis_content_download(user: str = Depends(api_role("admin")), db: Database = Depends(get_db)):
    """Prüfinhalt der eingestellten Version von ComplianceAsCode laden (im Hintergrund, Fortschritt unter Jobs →
    Server). Archiv ~175 MB, SHA-512 wird geprüft."""
    try:
        start_download(db, user)
    except ValueError as e:
        raise HTTPException(status_code=409, detail=str(e))
    return {"started": True}


@router.post("/cis/content/upload")
async def cis_content_upload(request: Request, user: str = Depends(api_role("admin")), db: Database = Depends(get_db)):
    """Ohne Internet: ``scap-security-guide-<version>.zip`` oder ``ssg-<produkt>-ds.xml`` hochladen (Feld ``file``)."""
    form = await request.form()
    up = form.get("file")
    if not hasattr(up, "read"):
        raise HTTPException(status_code=400, detail="Datei fehlt (Feld file)")
    return await import_upload(db, up, user)


async def import_upload(db: Database, up, user: str) -> dict:
    with tempfile.NamedTemporaryFile(delete=False) as tmp:
        try:
            await up.seek(0)
            shutil.copyfileobj(up.file, tmp)
            tmp.close()
            return cis.upload_and_import(db, tmp.name, getattr(up, "filename", "") or "", user)
        except ValueError as e:
            raise HTTPException(status_code=400, detail=str(e))
        finally:
            try:
                os.remove(tmp.name)
            except OSError:
                pass


@router.delete("/cis/content/{product}")
def cis_content_remove(product: str, user: str = Depends(api_role("admin")), db: Database = Depends(get_db)):
    if not cis.remove_content(db, product, user):
        raise HTTPException(status_code=404, detail="Kein Prüfinhalt für dieses System")
    return {"ok": True}


# --------------------------------------------------------------------------
# Agent
# --------------------------------------------------------------------------

@router.get("/agent/cis/content/{product}", tags=["agent"])
def agent_cis_content(product: str, host: dict = Depends(require_agent), db: Database = Depends(get_db)):
    """Datastream (gzip) für den Abgleich; der Agent prüft die SHA-256 aus dem Job."""
    if host.get("pending"):
        raise HTTPException(status_code=403, detail="Host wartet auf Freigabe")
    data = cis.content_blob(db, product)
    if data is None:
        raise HTTPException(status_code=404, detail="Kein Prüfinhalt für dieses System")
    return Response(data, media_type="application/gzip", headers={"Cache-Control": "no-store"})


@router.post("/agent/cis", tags=["agent"])
def agent_cis_result(body: dict[str, Any] = Body(...), host: dict = Depends(require_agent),
                     db: Database = Depends(get_db)):
    """Ergebnis eines CIS-Abgleichs (Agent ab 0.11.25): ``product``, ``profile``, ``version``, ``rules``
    [{id, t, r, s, c}], ``counts``, ``duration``, ``job_id``."""
    if host.get("pending"):
        raise HTTPException(status_code=403, detail="Host wartet auf Freigabe")
    try:
        s = cis.store_result(db, host, body)
    except ValueError as e:
        raise HTTPException(status_code=422, detail=str(e))
    return {"ok": True, "score": s["score"], "passed": s["passed"], "failed": s["failed"]}
