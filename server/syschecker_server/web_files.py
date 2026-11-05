"""Web-Oberfläche: Änderungen an überwachten Konfigurationsdateien (alle Hosts) und die Liste der Dateien."""

from __future__ import annotations

import time

from fastapi import APIRouter, Depends, Form, Request
from fastapi.responses import HTMLResponse

from . import filewatch
from .db import Database
from .deps import get_db, require_web_user, web_role
from .web import redirect, render

router = APIRouter(include_in_schema=False)


def files_overview(db: Database, q: str = "") -> dict:
    """Letzte Dateiänderungen (alle Hosts), Muster der überwachten Dateien, Anzahl überwachter Dateien."""
    where, params = "", []
    if q:
        where = "WHERE c.path LIKE ? OR h.hostname LIKE ?"
        params = [f"%{q}%", f"%{q}%"]
    changes = db.query(f"SELECT c.*, h.hostname FROM file_changes c JOIN hosts h ON h.id = c.host_id {where} "
                       "ORDER BY c.id DESC LIMIT 300", tuple(params))
    own = filewatch.patterns(db)
    for c in changes:
        c["about"] = filewatch.describe(c["path"])
    day = int(time.time()) - 86400
    recent = {"day": db.one("SELECT COUNT(*) AS n FROM file_changes WHERE ts >= ?", (day,))["n"],
              "week": db.one("SELECT COUNT(*) AS n FROM file_changes WHERE ts >= ?", (day - 6 * 86400,))["n"]}
    return {"file_changes": changes, "patterns": list(own or filewatch.DEFAULT_PATTERNS), "custom": own is not None,
            "recent": recent,
            "watched": db.one("SELECT COUNT(DISTINCT host_id) AS hosts, COUNT(*) AS files FROM host_files")}


@router.get("/files", response_class=HTMLResponse)
def files_page(request: Request, q: str = "", user: str = Depends(require_web_user), db: Database = Depends(get_db)):
    data = files_overview(db, q)
    return render(request, "files.html", show_host=True, q=q, **dict(data, patterns="\n".join(data["patterns"])))


@router.post("/files/patterns")
def files_patterns(patterns: str = Form(""), reset: str = Form(""), user: str = Depends(web_role("admin")),
                   db: Database = Depends(get_db)):
    try:
        saved = filewatch.save_patterns(db, "" if reset else patterns)
    except ValueError as e:
        return redirect("/files", err=str(e))
    db.audit(user, "files.patterns", "Standardliste" if saved is None else f"{len(saved)} Muster")
    return redirect("/files", msg="Gespeichert – gilt ab dem nächsten Bericht der Agents")
