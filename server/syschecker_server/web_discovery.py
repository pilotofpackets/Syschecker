"""Web und API: Gefundene Geräte (AD, DHCP) und die Einstellungen der Quellen (Verwaltung → Erkennung)."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Body, Depends, HTTPException, Request
from fastapi.responses import HTMLResponse
from pydantic import BaseModel

from . import discovery
from .db import Database
from .deps import api_role, get_db, require_web_user, web_role
from .web import redirect, render

router = APIRouter(include_in_schema=False)
api = APIRouter(prefix="/api/v1", tags=["discovery"])
FILTERS = {"unmanaged": "ohne Agent", "ad": "im AD, ohne Agent", "managed": "mit Agent", "ignored": "ignoriert",
           "foreign": "fremd", "": "alle"}
FETCH = {"ad": lambda db, cfg: discovery.fetch_ad(db, cfg["ad"]), "kea": lambda db, cfg: discovery.fetch_kea(cfg["kea"]),
         "opnsense": lambda db, cfg: discovery.fetch_opnsense(cfg["opnsense"])}


def _windows_servers(db: Database) -> list[dict]:
    return db.query("SELECT id, hostname, os_pretty FROM hosts WHERE os_id = 'windows' AND os_pretty LIKE '%Server%' "
                    "ORDER BY hostname COLLATE NOCASE")


@router.get("/discovery", response_class=HTMLResponse)
def discovery_page(request: Request, filter: str = "unmanaged", user: str = Depends(require_web_user),
                   db: Database = Depends(get_db)):
    cfg = discovery.config(db)
    return render(request, "discovery.html", rows=discovery.devices(db, filter), flt=filter, FILTERS=FILTERS,
                  STATUSES=discovery.STATUSES, cfg=cfg,
                  sources=db.query("SELECT * FROM discovery_sources ORDER BY source"),
                  counts={k: len(discovery.devices(db, k)) for k in FILTERS})


@router.post("/discovery/run")
def discovery_run(user: str = Depends(web_role("operator")), db: Database = Depends(get_db)):
    res = discovery.run_now(db)
    db.audit(user, "discovery.run", str(res)[:200])
    errors = [f"{k}: {v['error']}" for k, v in res.items() if isinstance(v, dict) and not v.get("ok")]
    if errors:
        return redirect("/discovery", err="; ".join(errors))
    if len(res) == 1:
        return redirect("/discovery", err="Keine Quelle eingeschaltet – Verwaltung → Erkennung (AD, DHCP)")
    return redirect("/discovery", msg=f"Abgeglichen – {res['new']} neue(s) Gerät(e)")


@router.post("/discovery/{device_id}/status")
async def discovery_status(request: Request, device_id: int, user: str = Depends(web_role("operator")),
                           db: Database = Depends(get_db)):
    form = await request.form()
    try:
        discovery.set_status(db, device_id, str(form.get("status") or ""), str(form.get("note") or ""), user)
    except ValueError as e:
        return redirect("/discovery", err=str(e))
    return redirect(f"/discovery?filter={form.get('back') or 'unmanaged'}", msg="Gespeichert")


@router.get("/settings/discovery", response_class=HTMLResponse)
def settings_page(request: Request, user: str = Depends(web_role("admin")), db: Database = Depends(get_db)):
    from . import auth_ext
    return render(request, "discovery_settings.html", cfg=discovery.config(db), win_servers=_windows_servers(db),
                  login_ldap=bool(auth_ext.config(db).get("ldap_urls")),
                  sources=db.query("SELECT * FROM discovery_sources ORDER BY source"))


def _form_to_data(form) -> dict:
    def b(key):
        return form.get(key) == "1"
    return {
        "interval_minutes": form.get("interval_minutes") or 30, "notify_new": b("notify_new"),
        "only_client_networks": b("only_client_networks"),
        "ad": {"enabled": b("ad_enabled"), "use_login_ldap": b("ad_use_login_ldap"), "urls": form.get("ad_urls", ""),
               "starttls": b("ad_starttls"), "bind_dn": form.get("ad_bind_dn", ""),
               "bind_password": form.get("ad_bind_password", ""), "bind_password_clear": b("ad_bind_password_clear"),
               "base_dn": form.get("ad_base_dn", ""), "filter": form.get("ad_filter") or "(objectCategory=computer)"},
        "kea": {"enabled": b("kea_enabled"), "url": form.get("kea_url", ""), "username": form.get("kea_username", ""),
                "password": form.get("kea_password", ""), "password_clear": b("kea_password_clear"),
                "fingerprint": form.get("kea_fingerprint", "")},
        "opnsense": {"enabled": b("opnsense_enabled"), "url": form.get("opnsense_url", ""),
                     "api_key": form.get("opnsense_api_key", ""), "api_secret": form.get("opnsense_api_secret", ""),
                     "api_secret_clear": b("opnsense_api_secret_clear"),
                     "fingerprint": form.get("opnsense_fingerprint", "")},
        "windows_dhcp": {"enabled": b("windows_dhcp_enabled"), "host_ids": form.getlist("windows_dhcp_hosts")},
    }


@router.post("/settings/discovery")
async def settings_save(request: Request, user: str = Depends(web_role("admin")), db: Database = Depends(get_db)):
    form = await request.form()
    try:
        discovery.save_config(db, _form_to_data(form), user)
    except ValueError as e:
        return redirect("/settings/discovery", err=str(e))
    return redirect("/settings/discovery", msg="Gespeichert")


def _test(db: Database, source: str) -> dict:
    if source not in FETCH:
        raise HTTPException(status_code=404, detail="Quelle: ad, kea oder opnsense")
    try:
        data = FETCH[source](db, discovery.config(db))
    except (discovery.DiscoveryError, OSError, ValueError) as e:
        return {"ok": False, "error": str(e)}
    return {"ok": True, "count": len(data), "sample": data[:5]}


@router.post("/settings/discovery/test/{source}")
def settings_test(source: str, user: str = Depends(web_role("admin")), db: Database = Depends(get_db)):
    r = _test(db, source)
    if not r["ok"]:
        return redirect("/settings/discovery", err=f"Test {source}: {r['error']}")
    names = ", ".join(x.get("hostname") or x.get("ip") or "?" for x in r["sample"])
    return redirect("/settings/discovery", msg=f"Test {source}: {r['count']} Einträge gelesen (z. B. {names or '–'})")


# --------------------------------------------------------------------------
# API
# --------------------------------------------------------------------------

@api.get("/discovery/devices")
def api_devices(filter: str = "", user: str = Depends(api_role("viewer")), db: Database = Depends(get_db)):
    """Gefundene Geräte. Filter: unmanaged (ohne Agent), ad (im AD, ohne Agent), managed, ignored, foreign."""
    if filter not in FILTERS:
        raise HTTPException(status_code=400, detail="filter: " + ", ".join(k for k in FILTERS if k))
    return discovery.devices(db, filter)


class DeviceStatus(BaseModel):
    status: str                      # new | ignored | foreign
    note: str = ""


@api.patch("/discovery/devices/{device_id}")
def api_device_status(device_id: int, req: DeviceStatus, user: str = Depends(api_role("operator")),
                      db: Database = Depends(get_db)):
    """Gerät ignorieren, als fremd markieren (wird nie angefasst, kein SSH-Push) oder zurück auf „neu“."""
    try:
        discovery.set_status(db, device_id, req.status, req.note, user)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    return db.one("SELECT * FROM discovered_devices WHERE id = ?", (device_id,))


@api.post("/discovery/run")
def api_run(user: str = Depends(api_role("operator")), db: Database = Depends(get_db)):
    """Alle eingeschalteten Quellen jetzt abgleichen (sonst im eingestellten Abstand)."""
    res = discovery.run_now(db)
    db.audit(user, "discovery.run", str(res)[:200])
    return res


@api.get("/discovery/sources")
def api_sources(user: str = Depends(api_role("viewer")), db: Database = Depends(get_db)):
    """Letzter Abgleich je Quelle (ok, Anzahl, Fehler)."""
    return db.query("SELECT * FROM discovery_sources ORDER BY source")


@api.get("/settings/discovery")
def api_settings(user: str = Depends(api_role("admin")), db: Database = Depends(get_db)):
    """Einstellungen der Quellen, Geheimnisse nur als …_set."""
    return discovery.masked(discovery.config(db))


@api.put("/settings/discovery")
def api_settings_put(body: dict[str, Any] = Body(...), user: str = Depends(api_role("admin")),
                     db: Database = Depends(get_db)):
    """Teiländerung, z. B. {"ad": {"enabled": true, "urls": "ldaps://dc1.firma.lan", "bind_dn": "…",
    "bind_password": "…", "base_dn": "DC=firma,DC=lan"}, "kea": {"enabled": true, "url": "http://dhcp1:8000"},
    "opnsense": {"enabled": true, "url": "https://fw", "api_key": "…", "api_secret": "…"},
    "windows_dhcp": {"enabled": true, "host_ids": ["…"]}, "interval_minutes": 30}."""
    try:
        cfg = discovery.save_config(db, body, user)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    return discovery.masked(cfg)


@api.post("/settings/discovery/test/{source}")
def api_settings_test(source: str, user: str = Depends(api_role("admin")), db: Database = Depends(get_db)):
    """Verbindung einer Quelle testen (ad, kea, opnsense): liest, übernimmt aber nichts."""
    return _test(db, source)
