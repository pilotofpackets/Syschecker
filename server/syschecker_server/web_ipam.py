"""Web und API: IPAM-Anbindung (Verwaltung → IPAM), Abgleich, freie Adressen, Adresse eines Bauplans eintragen."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Body, Depends, HTTPException, Request
from fastapi.responses import HTMLResponse

from . import ipam
from .db import Database
from .deps import api_role, get_db, web_role
from .web import redirect, render

router = APIRouter(include_in_schema=False)
api = APIRouter(prefix="/api/v1", tags=["ipam"])


def _test(db: Database) -> str:
    """Verbindung prüfen und gleich abgleichen – Meldung für die Oberfläche."""
    cfg = ipam.config(db)
    prov = ipam.provider(cfg)
    version = prov.test()
    res = ipam.sync(db, manual=True)
    return f"{version}: {res['networks']} Netze, {res['addresses']} Adressen übernommen"


# --------------------------------------------------------------------------
# Web
# --------------------------------------------------------------------------

@router.get("/settings/ipam", response_class=HTMLResponse)
def settings_page(request: Request, user: str = Depends(web_role("admin")), db: Database = Depends(get_db)):
    cfg = ipam.config(db)
    return render(request, "settings_ipam.html", cfg=ipam.masked(cfg), PROVIDERS=ipam.PROVIDERS, LABELS=ipam.FIELD_LABELS,
                  DEFAULTS=ipam.DEFAULTS, REQUIRED=ipam.REQUIRED,
                  snap=ipam.snapshot(db), configured=ipam.configured(cfg))


@router.post("/settings/ipam")
async def settings_save(request: Request, user: str = Depends(web_role("admin")), db: Database = Depends(get_db)):
    form = await request.form()
    data = {k: form.get(k) or "" for k in ("provider", "url", "token", "fingerprint", "interval_minutes")}
    if data["provider"] == "custom":
        data.update({k: form[k] for k in ("api_header", "api_networks", "api_addresses", "api_net_addresses") if k in form})
        data["fields"] = {k: form["f_" + k] for k in ipam.FIELDS if "f_" + k in form}
    data.update(enabled=form.get("enabled") == "1", register=form.get("register") == "1",
                token_clear=form.get("token_clear") == "1")
    try:
        cfg = ipam.save_config(db, data, user)
    except ValueError as e:
        return redirect("/settings/ipam", err=str(e))
    if form.get("action") != "test" or not ipam.configured(cfg):
        return redirect("/settings/ipam", msg="Gespeichert")
    try:
        return redirect("/settings/ipam", msg=f"Gespeichert – {_test(db)}")
    except ipam.IpamError as e:
        return redirect("/settings/ipam", err=f"Gespeichert, aber die Verbindung klappt nicht: {e}")


@router.post("/ipam/sync")
def sync_now(request: Request, user: str = Depends(web_role("operator")), db: Database = Depends(get_db)):
    try:
        res = ipam.sync(db, user, manual=True)
    except ipam.IpamError as e:
        return redirect("/network#ipam", err=f"IPAM: {e}")
    db.audit(user, "ipam.sync", f"{res['networks']} Netze, {res['addresses']} Adressen")
    return redirect("/network#ipam", msg=f"IPAM abgeglichen: {res['networks']} Netze, {res['addresses']} Adressen")


@router.get("/ipam/free")
def free_web(network: str, count: int = 1, user: str = Depends(web_role("operator")), db: Database = Depends(get_db)):
    """Für das Bauplan-Formular: Maske, Gateway, VLAN und die nächsten freien Adressen eines IPAM-Netzes."""
    try:
        return ipam.free_ips(db, network, count)
    except ipam.IpamError as e:
        raise HTTPException(status_code=502, detail=str(e))


@router.post("/plans/{plan_id}/ipam")
def plan_register(plan_id: int, user: str = Depends(web_role("operator")), db: Database = Depends(get_db)):
    row = db.get_plan(plan_id)
    if not row:
        raise HTTPException(status_code=404)
    try:
        msg = ipam.register(db, row["plan"], plan_id, user)
    except ipam.IpamError as e:
        return redirect(f"/plans/{plan_id}", err=f"IPAM: {e}")
    db.plan_log(plan_id, msg)
    db.audit(user, "ipam.register", msg)
    return redirect(f"/plans/{plan_id}", msg=msg)


# --------------------------------------------------------------------------
# API
# --------------------------------------------------------------------------

@api.get("/ipam")
def api_state(user: str = Depends(api_role("viewer")), db: Database = Depends(get_db)):
    """Letzter Abgleich mit dem IPAM: ``configured``, ``provider``, ``fetched_at``, ``error`` und ``networks``
    (id, prefix, family 4|6, name, vlan, vlan_name, gateway, site, reserved, addresses [ip, name, description, mac])."""
    cfg = ipam.config(db)
    snap = ipam.snapshot(db)
    return {"configured": ipam.configured(cfg), "provider": cfg["provider"] if ipam.configured(cfg) else None,
            "fetched_at": snap.get("fetched_at"), "error": snap.get("error") or "",
            "networks": ipam.networks(db)}


@api.get("/ipam/lookup")
def api_lookup(ip: str, user: str = Depends(api_role("viewer")), db: Database = Depends(get_db)):
    """Rückwärtsauflösung aus dem letzten Abgleich: Name, Beschreibung und Netz zu einer IPv4- oder IPv6-Adresse
    (``found: false``, wenn sie im IPAM nicht steht; ``network`` = Netz aus dem IPAM, in dem sie liegt)."""
    hit = ipam.lookup(db).get(ipam.norm(ip))
    net = ipam.network_of(db, ip)
    return {"ip": ip.strip(), "found": bool(hit), **(hit or {}),
            "network": {k: v for k, v in net.items() if k != "addresses"} if net else None}


@api.get("/ipam/networks/{network_id}/free")
def api_free(network_id: str, count: int = 1, user: str = Depends(api_role("operator")),
             db: Database = Depends(get_db)):
    """Nächste freie Adressen eines IPv4- oder IPv6-Netzes (frisch aus dem IPAM, ohne die in syschecker belegten),
    dazu ``family``, Präfixlänge, Gateway und VLAN – für Baupläne: ``network.ipv4.address`` bzw.
    ``network.ipv6.address`` = ip/prefixlen, ``network.ipam`` bzw. ``network.ipam6`` = {network_id, register}."""
    try:
        return ipam.free_ips(db, network_id, count)
    except ipam.IpamError as e:
        raise HTTPException(status_code=502, detail=str(e))


@api.post("/ipam/sync")
def api_sync(user: str = Depends(api_role("operator")), db: Database = Depends(get_db)):
    """Netze und Adressen jetzt abgleichen (sonst im eingestellten Abstand) – erscheint unter Jobs."""
    try:
        res = ipam.sync(db, user, manual=True)
    except ipam.IpamError as e:
        raise HTTPException(status_code=502, detail=str(e))
    db.audit(user, "ipam.sync", f"{res['networks']} Netze, {res['addresses']} Adressen")
    return res


@api.post("/plans/{plan_id}/ipam")
def api_plan_register(plan_id: int, user: str = Depends(api_role("operator")), db: Database = Depends(get_db)):
    """Feste IPv4-Adresse des Bauplans im IPAM eintragen (Hostname, MAC, Bauplan). 409, wenn sie dort unter einem
    anderen Namen steht – dann wird nichts geändert. Gelöscht wird im IPAM nie etwas."""
    row = db.get_plan(plan_id)
    if not row:
        raise HTTPException(status_code=404, detail="Bauplan nicht gefunden")
    try:
        msg = ipam.register(db, row["plan"], plan_id, user)
    except ipam.IpamConflict as e:
        raise HTTPException(status_code=409, detail=str(e))
    except ipam.IpamError as e:
        raise HTTPException(status_code=502, detail=str(e))
    db.plan_log(plan_id, msg)
    db.audit(user, "ipam.register", msg)
    return {"message": msg}


@api.get("/settings/ipam")
def api_settings(user: str = Depends(api_role("admin")), db: Database = Depends(get_db)):
    """Einstellungen der IPAM-Anbindung, das Token nur als ``token_set``."""
    return ipam.masked(ipam.config(db))


@api.put("/settings/ipam")
def api_settings_put(body: dict[str, Any] = Body(...), user: str = Depends(api_role("admin")),
                     db: Database = Depends(get_db)):
    """Teiländerung, z. B. {"enabled": true, "provider": "netbox" | "custom", "url": "https://netbox.firma.lan",
    "token": "…", "fingerprint": "", "register": true, "interval_minutes": 15}. Token leer = unverändert,
    ``token_clear`` löscht es. Bei ``custom`` dazu ``api_header``, ``api_networks``, ``api_addresses``,
    ``api_net_addresses`` und ``fields`` (Feldnamen der eigenen API)."""
    try:
        return ipam.masked(ipam.save_config(db, body, user))
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))


@api.post("/settings/ipam/test")
def api_settings_test(user: str = Depends(api_role("admin")), db: Database = Depends(get_db)):
    """Verbindung prüfen und gleich abgleichen."""
    try:
        return {"message": _test(db)}
    except ipam.IpamError as e:
        raise HTTPException(status_code=502, detail=str(e))
