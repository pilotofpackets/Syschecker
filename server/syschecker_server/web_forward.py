"""Web-Oberfläche: Weiterleitung an Syslog, Splunk HEC und SIEM (HTTP/JSON)."""

from __future__ import annotations

import json
import urllib.parse

from fastapi import APIRouter, Depends, Request
from fastapi.responses import HTMLResponse

from . import forward
from .db import Database
from .deps import get_db, web_role
from .web import redirect, render

router = APIRouter(include_in_schema=False)


@router.get("/settings/forward", response_class=HTMLResponse)
def forward_page(request: Request, user: str = Depends(web_role("admin")), db: Database = Depends(get_db)):
    try:
        status = json.loads(db.get_setting("forward_status") or "{}")
    except ValueError:
        status = {}
    return render(request, "forward.html", cfg=forward.masked(forward.config(db)), status=status,
                  pending=forward.pending(db), FACILITIES=forward.FACILITIES, server=forward.server_name())


@router.post("/settings/forward")
async def forward_save(request: Request, user: str = Depends(web_role("admin")), db: Database = Depends(get_db)):
    form = await request.form()
    data = {k: form.get(k) for k in form.keys()}
    action = data.pop("action", "save")
    try:
        cfg = forward.save_config(db, data)
    except ValueError as e:
        return redirect("/settings/forward", err=str(e))
    db.audit(user, "forward.config", ", ".join(f"{t} {'an' if cfg[f'{t}_enabled'] else 'aus'}" for t in forward.TARGETS))
    if action.startswith("test_"):
        target = action[5:]
        if target not in forward.TARGETS:
            return redirect("/settings/forward", err="Unbekanntes Ziel")
        try:
            return redirect("/settings/forward", msg=forward.test(db, target))
        except forward.ForwardError as e:
            return redirect("/settings/forward", err=f"Test fehlgeschlagen: {e}")
    if action.startswith("fingerprint_"):
        target = action[12:]
        if target == "syslog":
            host, port = cfg["syslog_host"].strip("[]"), int(cfg["syslog_port"])
        elif target in ("splunk", "http"):
            u = urllib.parse.urlsplit(cfg[f"{target}_url"])
            host, port = u.hostname or "", u.port or 443
        else:
            return redirect("/settings/forward", err="Unbekanntes Ziel")
        try:
            fp = forward.peer_fingerprint(host, port)
        except OSError as e:
            return redirect("/settings/forward", err=f"Fingerprint nicht abrufbar: {e}")
        forward.save_config(db, {**{k: v for k, v in cfg.items() if k not in forward.SECRETS},
                                 f"{target}_fingerprint": fp})
        db.audit(user, "forward.fingerprint", f"{target}: {fp}")
        return redirect("/settings/forward", msg=f"Fingerprint übernommen: {fp} – bitte mit dem Server vergleichen")
    return redirect("/settings/forward", msg="Gespeichert")
