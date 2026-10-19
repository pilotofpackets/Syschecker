"""Web-Oberfläche: Weiterleitung an Syslog, Splunk HEC und SIEM (HTTP/JSON)."""

from __future__ import annotations

import json

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import HTMLResponse

from . import adminops, forward
from .db import Database
from .deps import get_db, web_role
from .web import redirect, render

router = APIRouter(include_in_schema=False)


TARGET_INFO = {
    "syslog": ("≡", "Syslog", "an rsyslog, syslog-ng, Graylog, QRadar, ArcSight … (UDP, TCP oder TLS)"),
    "splunk": ("S", "Splunk (HTTP Event Collector)", "direkt in einen Splunk-Index"),
    "http": ("{ }", "SIEM / HTTP (JSON)", "Elastic/Logstash, Graylog, Wazuh, Sentinel-Logic-App oder eigene Annahme"),
}


def _status(db: Database) -> dict:
    try:
        return json.loads(db.get_setting("forward_status") or "{}")
    except ValueError:
        return {}


@router.get("/settings/log-forwarding", response_class=HTMLResponse)
def forward_page(request: Request, user: str = Depends(web_role("admin")), db: Database = Depends(get_db)):
    return render(request, "forward.html", cfg=forward.masked(forward.config(db)), status=_status(db),
                  pending=forward.pending(db), TARGET_INFO=TARGET_INFO, server=forward.server_name())


@router.get("/settings/log-forwarding/{target}", response_class=HTMLResponse)
def forward_target_page(request: Request, target: str, user: str = Depends(web_role("admin")),
                        db: Database = Depends(get_db)):
    if target not in forward.TARGETS:
        raise HTTPException(status_code=404)
    return render(request, "forward_target.html", t=target, info=TARGET_INFO[target],
                  cfg=forward.masked(forward.config(db)), st=_status(db).get(target) or {},
                  waiting=forward.pending(db).get(target, 0), FACILITIES=forward.FACILITIES,
                  server=forward.server_name())


@router.post("/settings/log-forwarding/{target}")
async def forward_target_save(request: Request, target: str, user: str = Depends(web_role("admin")),
                              db: Database = Depends(get_db)):
    """Ein Ziel speichern (die anderen bleiben, wie sie sind); action = save | test | fingerprint."""
    if target not in forward.TARGETS:
        raise HTTPException(status_code=404)
    form = await request.form()
    back = f"/settings/log-forwarding/{target}"
    data = {k: ("1" if v else "") if isinstance(v, bool) else v for k, v in forward.config(db).items()
            if k not in forward.SECRETS}
    for key in forward.DEFAULTS:
        if key.startswith(target + "_"):
            if isinstance(forward.DEFAULTS[key], bool):
                data[key] = form.get(key) or ""
            elif key in form:
                data[key] = form.get(key)
            if f"{key}_clear" in form:
                data[f"{key}_clear"] = form.get(f"{key}_clear")
    try:
        cfg = forward.save_config(db, data)
    except ValueError as e:
        return redirect(back, err=str(e))
    db.audit(user, "forward.config", ", ".join(f"{t} {'an' if cfg[f'{t}_enabled'] else 'aus'}" for t in forward.TARGETS))
    action = form.get("action") or "save"
    if action == "test":
        try:
            return redirect(back, msg=forward.test(db, target))
        except forward.ForwardError as e:
            return redirect(back, err=f"Test fehlgeschlagen: {e}")
    if action == "fingerprint":
        try:
            fp = adminops.forward_fingerprint(db, user, target)
        except ValueError as e:
            return redirect(back, err=str(e))
        except OSError as e:
            return redirect(back, err=f"Fingerprint nicht abrufbar: {e}")
        return redirect(back, msg=f"Fingerprint übernommen: {fp} – bitte mit dem Server vergleichen")
    return redirect(back, msg="Gespeichert")


@router.post("/settings/log-forwarding")
async def forward_save(request: Request, user: str = Depends(web_role("admin")), db: Database = Depends(get_db)):
    form = await request.form()
    data = {k: form.get(k) for k in form.keys()}
    action = data.pop("action", "save")
    try:
        cfg = forward.save_config(db, data)
    except ValueError as e:
        return redirect("/settings/log-forwarding", err=str(e))
    db.audit(user, "forward.config", ", ".join(f"{t} {'an' if cfg[f'{t}_enabled'] else 'aus'}" for t in forward.TARGETS))
    if action.startswith("test_"):
        target = action[5:]
        if target not in forward.TARGETS:
            return redirect("/settings/log-forwarding", err="Unbekanntes Ziel")
        try:
            return redirect("/settings/log-forwarding", msg=forward.test(db, target))
        except forward.ForwardError as e:
            return redirect("/settings/log-forwarding", err=f"Test fehlgeschlagen: {e}")
    if action.startswith("fingerprint_"):
        try:
            fp = adminops.forward_fingerprint(db, user, action[12:])
        except ValueError as e:
            return redirect("/settings/log-forwarding", err=str(e))
        except OSError as e:
            return redirect("/settings/log-forwarding", err=f"Fingerprint nicht abrufbar: {e}")
        return redirect("/settings/log-forwarding", msg=f"Fingerprint übernommen: {fp} – bitte mit dem Server vergleichen")
    return redirect("/settings/log-forwarding", msg="Gespeichert")
