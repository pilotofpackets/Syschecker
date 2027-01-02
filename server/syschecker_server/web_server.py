"""Web-Oberfläche: Server-Adresse ändern / Server-Umzug.

Die neue Adresse gilt sofort für install.sh, USB/PXE, cloud-init und Links. Agents bekommen sie mit der Antwort
auf ihren nächsten Bericht, prüfen sie (GET /healthz mit TLS-Prüfung) und stellen erst dann um – die bisherige
Adresse bleibt als Rückfall gespeichert. Fällt nur das DNS aus, nutzen Agents die zuletzt bekannte IP.
"""

from __future__ import annotations

import ipaddress
import re
import urllib.error
import urllib.parse
import urllib.request

from fastapi import APIRouter, Depends, Form, Request
from fastapi.responses import HTMLResponse

from . import manuals, tlsctx
from .db import Database
from .deps import get_db, get_settings, web_role
from .web import redirect, render

router = APIRouter(include_in_schema=False)
URL_RE = re.compile(r"^https?://[A-Za-z0-9.-]+(:\d{1,5})?$|^https?://\[[0-9a-fA-F:]+\](:\d{1,5})?$")


def is_ip(url: str) -> bool:
    host = urllib.parse.urlsplit(url).hostname or ""
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def probe(url: str) -> str:
    """Erreicht der Server sich selbst unter der neuen Adresse? (Hinweis – Agents prüfen selbst noch einmal)"""
    try:
        with urllib.request.urlopen(url + "/healthz", timeout=10, context=tlsctx.context()) as r:
            return "" if r.status < 400 else f"HTTP {r.status}"
    except urllib.error.URLError as e:
        return str(getattr(e, "reason", e))
    except OSError as e:
        return str(e)


def overview(db: Database, settings) -> dict:
    """Aktuelle Adresse und Hosts, die noch nicht umgestellt haben."""
    current = settings.public_url
    hosts = db.query("SELECT id, hostname, agent_server_url, last_seen FROM hosts ORDER BY hostname")
    pending = [h for h in hosts if current and (h["agent_server_url"] or "") != current]
    return {"current": current, "env_url": getattr(settings, "public_url_env", ""),
            "overridden": bool(db.get_setting("public_url")), "ip_based": is_ip(current) if current else False,
            "hosts_total": len(hosts), "pending": pending}


def check_url(url: str, settings) -> str:
    url = url.strip().rstrip("/")
    if not URL_RE.match(url):
        raise ValueError("Adresse wie https://syschecker.firma.lan angeben (ohne Pfad)")
    if url.startswith("http://") and settings.require_https:
        raise ValueError("Ohne HTTPS nur im Testbetrieb (SYSCHECKER_REQUIRE_HTTPS=false)")
    return url


def unreachable_message(url: str, problem: str) -> str:
    return (f"{url} vom Server aus nicht erreichbar ({problem}). Erst DNS und Zertifikat einrichten – oder "
            "„trotzdem übernehmen“, wenn der Server sich selbst nicht unter dieser Adresse erreicht (Split-DNS)")


def reset_url(db: Database, settings, user: str) -> str:
    db.execute("DELETE FROM settings WHERE key = 'public_url'")
    settings.public_url = getattr(settings, "public_url_env", "") or settings.public_url
    db.audit(user, "server.url_reset", settings.public_url)
    return settings.public_url


def set_url(db: Database, settings, user: str, url: str) -> None:
    db.set_setting("public_url", url)
    settings.public_url = url
    db.audit(user, "server.url", url)


@router.get("/settings/server", response_class=HTMLResponse)
def server_page(request: Request, user: str = Depends(web_role("admin")), db: Database = Depends(get_db),
                settings=Depends(get_settings), test: str = ""):
    return render(request, "server_address.html", test=test, **overview(db, settings))


@router.post("/settings/server")
def server_save(request: Request, url: str = Form(""), action: str = Form("save"),
                user: str = Depends(web_role("admin")), db: Database = Depends(get_db),
                settings=Depends(get_settings)):
    if action == "reset":
        reset_url(db, settings, user)
        return redirect("/settings/server", msg="Zurück auf SYSCHECKER_PUBLIC_URL – Agents werden nicht umgestellt")
    try:
        url = check_url(url, settings)
    except ValueError as e:
        return redirect("/settings/server", err=str(e))
    problem = probe(url)
    if action == "test":
        return redirect("/settings/server", msg=f"{url} erreichbar" if not problem else None,
                        err=f"{url} vom Server aus nicht erreichbar: {problem}" if problem else None)
    if problem and action != "force":
        return redirect("/settings/server", err=unreachable_message(url, problem))
    set_url(db, settings, user, url)
    return redirect("/settings/server", msg=f"Neue Adresse {url} gilt ab sofort; Agents stellen beim nächsten "
                                            "Bericht um (spätestens nach dem Berichtsintervall)")


# --------------------------------------------------------------------------
# syschecker aktualisieren (Updater auf dem Host, siehe selfupdate.py)
# --------------------------------------------------------------------------

@router.get("/settings/update", response_class=HTMLResponse)
def update_page(request: Request, user: str = Depends(web_role("admin")), db: Database = Depends(get_db)):
    from . import selfupdate
    from .provisioning import base_url
    return render(request, "settings_update.html", st=selfupdate.status(db), token=None, url=base_url(request),
                  notes=manuals.release_notes, live_key=selfupdate.live_key)


@router.get("/settings/update/live")
def update_live(user: str = Depends(web_role("admin")), db: Database = Depends(get_db)):
    """Stand eines laufenden Updates für die offene Seite (fragt alle 2 s, auch über den Neustart hinweg)."""
    from . import selfupdate
    st = selfupdate.status(db)
    return {"key": selfupdate.live_key(st), "log": st["log"]}


@router.post("/settings/update/signers", response_class=HTMLResponse)
def update_signers(request: Request, keys: str = Form(""), user: str = Depends(web_role("admin")),
                   db: Database = Depends(get_db)):
    from . import selfupdate
    from .provisioning import base_url
    try:
        selfupdate.set_signers(db, keys, user)
    except ValueError as e:                        # Eingabe behalten, Dialog wieder öffnen
        return render(request, "settings_update.html", st=selfupdate.status(db), token=None, url=base_url(request),
                      notes=manuals.release_notes, live_key=selfupdate.live_key, sign_error=str(e),
                      sign_input="" if "PRIVATE KEY" in keys else keys[:4000])
    return redirect("/settings/update", msg="Schlüssel gespeichert – der Updater prüft ab dem nächsten Lauf "
                                            "(innerhalb einer Minute) jede Signatur")


@router.post("/settings/update")
def update_request(version: str = Form(...), user: str = Depends(web_role("admin")), db: Database = Depends(get_db)):
    from . import selfupdate
    try:
        selfupdate.request_update(db, version.strip(), user)
    except ValueError as e:
        return redirect("/settings/update", err=str(e))
    return redirect("/settings/update", msg=f"Update auf {version} angefordert – der Updater beginnt innerhalb einer "
                                            "Minute. syschecker ist währenddessen kurz nicht erreichbar.")


@router.post("/settings/update/token", response_class=HTMLResponse)
def update_token(request: Request, user: str = Depends(web_role("admin")), db: Database = Depends(get_db)):
    from . import selfupdate
    token = selfupdate.new_token(db)
    db.audit(user, "system.updater_token", "neu erzeugt")
    from .provisioning import base_url
    return render(request, "settings_update.html", st=selfupdate.status(db), token=token, url=base_url(request),
                  notes=manuals.release_notes, live_key=selfupdate.live_key)
