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
FIELDS = {"kea": ("name", "url", "username", "password", "fingerprint"),
          "opnsense": ("name", "url", "api_key", "api_secret", "fingerprint")}


def _windows_servers(db: Database) -> list[dict]:
    return db.query("SELECT id, hostname, os_pretty FROM hosts WHERE os_id = 'windows' AND os_pretty LIKE '%Server%' "
                    "ORDER BY hostname COLLATE NOCASE")


@router.get("/discovery", response_class=HTMLResponse)
def discovery_page(request: Request, filter: str = "unmanaged", user: str = Depends(require_web_user),
                   db: Database = Depends(get_db)):
    cfg = discovery.config(db)
    sources = db.query("SELECT * FROM discovery_sources ORDER BY source")
    configured = any(st["enabled"] for st in _source_state(cfg, sources).values())
    return render(request, "discovery.html", rows=discovery.devices(db, filter), flt=filter, FILTERS=FILTERS,
                  STATUSES=discovery.STATUSES, cfg=cfg, sources=sources, configured=configured,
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
    return redirect("/discovery", msg=("Abgeglichen – 1 neues Gerät" if res['new'] == 1 else f"Abgeglichen – {res['new']} neue Geräte"))


@router.post("/discovery/{device_id}/status")
async def discovery_status(request: Request, device_id: int, user: str = Depends(web_role("operator")),
                           db: Database = Depends(get_db)):
    form = await request.form()
    try:
        discovery.set_status(db, device_id, str(form.get("status") or ""), str(form.get("note") or ""), user)
    except ValueError as e:
        return redirect("/discovery", err=str(e))
    return redirect(f"/discovery?filter={form.get('back') or 'unmanaged'}", msg="Gespeichert")


SOURCE_PAGES = {  # Seite → (Symbol, Titel, Kurzbeschreibung)
    "ad": ("◎", "Active Directory", "Computerkonten lesen (LDAP)"),
    "windows-dhcp": ("⊞", "Windows-DHCP", "Leases über den Windows-Agent auf dem DHCP-Server"),
    "kea": ("K", "Kea DHCP", "Leases über den Control Agent, je Server eine Instanz"),
    "opnsense": ("◈", "OPNsense", "Leases über die API, je Firewall eine Instanz"),
}


def _source_state(cfg: dict, sources: list[dict]) -> dict:
    """Je Seite: eingeschaltet?, Anzahl (Instanzen/Server), letzter Abgleich (ok, Fehler, Einträge)."""
    def runs(prefix):
        return [s for s in sources if s["source"] == prefix or s["source"].startswith(prefix + ":")]
    out = {}
    for page, src, prefix in (("ad", "ad", "ad"), ("windows-dhcp", "windows_dhcp", "windows"),
                              ("kea", "kea", "kea"), ("opnsense", "opnsense", "opnsense")):
        rows = runs(prefix)
        if src in discovery.MULTI:
            enabled, count = sum(1 for i in cfg[src] if i["enabled"]), len(cfg[src])
        elif src == "windows_dhcp":
            enabled, count = cfg[src]["enabled"], len(cfg[src]["host_ids"])
        else:
            enabled, count = cfg[src]["enabled"], 0
        out[page] = {"enabled": bool(enabled), "count": count, "errors": [r for r in rows if not r["ok"]],
                     "entries": sum(r["count"] or 0 for r in rows if r["ok"]),
                     "last_run": max((r["last_run"] or 0 for r in rows), default=0)}
    return out


@router.get("/settings/discovery", response_class=HTMLResponse)
def settings_page(request: Request, user: str = Depends(web_role("admin")), db: Database = Depends(get_db)):
    cfg = discovery.config(db)
    sources = db.query("SELECT * FROM discovery_sources ORDER BY source")
    return render(request, "discovery_settings.html", cfg=cfg, sources=sources, PAGES=SOURCE_PAGES,
                  state=_source_state(cfg, sources))


@router.get("/settings/discovery/{page}", response_class=HTMLResponse)
def source_page(request: Request, page: str, user: str = Depends(web_role("admin")), db: Database = Depends(get_db)):
    from . import auth_ext
    if page not in SOURCE_PAGES:
        raise HTTPException(status_code=404)
    cfg = discovery.config(db)
    sources = db.query("SELECT * FROM discovery_sources ORDER BY source")
    return render(request, "discovery_source.html", page=page, info=SOURCE_PAGES[page], cfg=cfg,
                  state=_source_state(cfg, sources)[page], sources=sources, win_servers=_windows_servers(db),
                  login_ldap=bool(auth_ext.config(db).get("ldap_urls")))


def _form_rows(form, src: str) -> list[dict]:
    """Zeilen <src>-<i>-<feld> der Einstellungsseite; eine leere neue Zeile wird übergangen."""
    out = []
    for i in range(min(int(form.get(f"{src}_rows") or 0), discovery.MAX_INSTANCES + 1)):
        p = f"{src}-{i}-"
        item = {k: str(form.get(p + k) or "") for k in FIELDS[src]}
        item.update(enabled=form.get(p + "enabled") == "1", delete=form.get(p + "delete") == "1",
                    previous_name=str(form.get(p + "previous_name") or ""))
        secret = discovery.SECRETS[src][0]
        item[secret + "_clear"] = form.get(p + secret + "_clear") == "1"
        if not item["previous_name"] and not item["url"].strip() and not item["name"].strip():
            continue
        out.append(item)
    return out


# Formular-Abschnitt → Seite, auf die nach dem Speichern bzw. Testen zurückgeleitet wird
SECTION_PAGE = {"general": "/settings/discovery", "ad": "/settings/discovery/ad",
                "windows_dhcp": "/settings/discovery/windows-dhcp", "kea": "/settings/discovery/kea",
                "opnsense": "/settings/discovery/opnsense"}


def _form_to_data(form) -> dict:
    """Formular → Teiländerung. Mit `section` nur dieser Abschnitt (die übrigen bleiben, wie sie sind)."""
    def b(key):
        return form.get(key) == "1"
    section = str(form.get("section") or "")
    if section == "general":
        return {"interval_minutes": form.get("interval_minutes") or 30, "notify_new": b("notify_new"),
                "only_client_networks": b("only_client_networks")}
    if section == "ad":
        return {"ad": {"enabled": b("ad_enabled"), "use_login_ldap": b("ad_use_login_ldap"),
                       "urls": form.get("ad_urls", ""), "starttls": b("ad_starttls"),
                       "bind_dn": form.get("ad_bind_dn", ""), "bind_password": form.get("ad_bind_password", ""),
                       "bind_password_clear": b("ad_bind_password_clear"), "base_dn": form.get("ad_base_dn", ""),
                       "filter": form.get("ad_filter") or "(objectCategory=computer)"}}
    if section == "windows_dhcp":
        return {"windows_dhcp": {"enabled": b("windows_dhcp_enabled"), "host_ids": form.getlist("windows_dhcp_hosts")}}
    if section in discovery.MULTI:
        return {section: _form_rows(form, section)}
    data = {
        "interval_minutes": form.get("interval_minutes") or 30, "notify_new": b("notify_new"),
        "only_client_networks": b("only_client_networks"),
        "ad": {"enabled": b("ad_enabled"), "use_login_ldap": b("ad_use_login_ldap"), "urls": form.get("ad_urls", ""),
               "starttls": b("ad_starttls"), "bind_dn": form.get("ad_bind_dn", ""),
               "bind_password": form.get("ad_bind_password", ""), "bind_password_clear": b("ad_bind_password_clear"),
               "base_dn": form.get("ad_base_dn", ""), "filter": form.get("ad_filter") or "(objectCategory=computer)"},
        "windows_dhcp": {"enabled": b("windows_dhcp_enabled"), "host_ids": form.getlist("windows_dhcp_hosts")},
    }
    for src in discovery.MULTI:
        if f"{src}_rows" in form:                    # sonst bleiben die Instanzen, wie sie sind
            data[src] = _form_rows(form, src)
    return data


@router.post("/settings/discovery")
async def settings_save(request: Request, user: str = Depends(web_role("admin")), db: Database = Depends(get_db)):
    form = await request.form()
    back = SECTION_PAGE.get(str(form.get("section") or ""), "/settings/discovery")
    try:
        discovery.save_config(db, _form_to_data(form), user)
    except ValueError as e:
        return redirect(back, err=str(e))
    return redirect(back, msg="Gespeichert")


def _test(db: Database, source: str) -> dict:
    cfg = discovery.config(db)
    if source == "ad":
        fetch = lambda: discovery.fetch_ad(db, cfg["ad"])                        # noqa: E731
    else:
        found = discovery.find_instance(cfg, source)
        if not found:
            names = ", ".join(f"{src}:{i['name']}" for src, i in discovery.instances(cfg, enabled_only=False))
            raise HTTPException(status_code=404, detail="Quelle: ad" + (f", {names}" if names else "")
                                + " (kea bzw. opnsense allein nur bei genau einer Instanz)")
        fetch = lambda: discovery.FETCH[found[0]](found[1])                       # noqa: E731
    try:
        data = fetch()
    except (discovery.DiscoveryError, OSError, ValueError) as e:
        return {"ok": False, "error": str(e)}
    return {"ok": True, "count": len(data), "sample": data[:5]}


@router.post("/settings/discovery/test/{source}")
def settings_test(source: str, user: str = Depends(web_role("admin")), db: Database = Depends(get_db)):
    r = _test(db, source)
    back = SECTION_PAGE.get(source.split(":")[0], "/settings/discovery")
    if not r["ok"]:
        return redirect(back, err=f"Test {source}: {r['error']}")
    names = ", ".join(x.get("hostname") or x.get("ip") or "?" for x in r["sample"])
    return redirect(back, msg=f"Test {source}: {r['count']} Einträge gelesen (z. B. {names or '–'})")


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
    "bind_password": "…", "base_dn": "DC=firma,DC=lan"},
    "kea": [{"name": "dhcp-berlin", "url": "http://dhcp1.berlin:8000"}, {"name": "dhcp-hamburg", "url": "…"}],
    "opnsense": [{"name": "fw-berlin", "url": "https://fw.berlin", "api_key": "…", "api_secret": "…"}],
    "windows_dhcp": {"enabled": true, "host_ids": ["…"]}, "interval_minutes": 30}.
    Kea/OPNsense: die Liste ersetzt alle Instanzen dieser Art; fehlende Felder und leere Geheimnisse bleiben wie bei
    der Instanz gleichen Namens (umbenennen mit "previous_name"), {"name": "…", "delete": true} entfernt eine.
    Gibt es höchstens eine Instanz, geht auch ein einzelnes Objekt ({"kea": {"enabled": false}})."""
    try:
        cfg = discovery.save_config(db, body, user)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    return discovery.masked(cfg)


@api.post("/settings/discovery/test/{source}")
def api_settings_test(source: str, user: str = Depends(api_role("admin")), db: Database = Depends(get_db)):
    """Verbindung einer Quelle testen (ad, kea:<name>, opnsense:<name>; kea/opnsense allein bei genau einer
    Instanz): liest, übernimmt aber nichts."""
    return _test(db, source)
