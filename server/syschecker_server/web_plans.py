"""Web-Oberfläche: Host-Baupläne ("Neuer Host"), Soll-Zustand je Host und Proxmox-Einstellungen."""

from __future__ import annotations

import json
import re

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import HTMLResponse

from . import hostplan, installers, proxmox
from .db import Database, has_role, normalize_mac
from .deps import current_user, get_db, require_web_user, web_role
from .provisioning import base_url, ca_pem, prov_url
from markupsafe import Markup

from .web import _visible_token, redirect, render, templates

router = APIRouter(include_in_schema=False)

METHODS = {"proxmox": "Proxmox-VM", "pxe": "PXE", "iso": "USB/ISO", "agent": "bestehender Host"}
_STATUS_CLASS = {"verbunden": "ok", "installiert": "warn", "wird erstellt": "warn", "fehlgeschlagen": "crit"}


def plan_status(status: str) -> Markup:
    return Markup('<span class="badge {}">{}</span>').format(_STATUS_CLASS.get(status, ""), status)


templates.env.globals.update(METHODS=METHODS, plan_status=plan_status)


# --------------------------------------------------------------------------
# Formular <-> Bauplan
# --------------------------------------------------------------------------

def users_from_form(form) -> list[dict]:
    idx = sorted({int(m.group(1)) for k in form.keys() if (m := re.match(r"^u(\d+)_name$", k))})
    users = []
    for i in idx:
        name = (form.get(f"u{i}_name") or "").strip()
        if not name:
            continue
        users.append({"name": name, "password": form.get(f"u{i}_password") or None,
                      "password_hash": form.get(f"u{i}_password_hash") or "",
                      "ssh_keys": [k.strip() for k in (form.get(f"u{i}_keys") or "").splitlines() if k.strip()],
                      "sudo": form.get(f"u{i}_sudo") == "1", "groups": form.get(f"u{i}_groups") or "",
                      "shell": form.get(f"u{i}_shell") or "/bin/bash"})
    return users


def plan_from_form(form) -> dict:
    return {
        "hostname": form.get("hostname"), "profile": form.get("profile"), "method": form.get("method"),
        "mac": normalize_mac(form.get("mac") or "") or (form.get("mac") or ""),
        "network": {
            "interface": form.get("iface"), "vlan": form.get("vlan") if form.get("net_mode") == "vlan" else None,
            "mtu": form.get("mtu"),
            "ipv4": {"mode": form.get("ipv4_mode"), "address": form.get("ipv4_address"),
                     "netmask": form.get("ipv4_netmask"), "gateway": form.get("ipv4_gateway")},
            "ipv6": {"mode": form.get("ipv6_mode"), "address": form.get("ipv6_address"),
                     "gateway": form.get("ipv6_gateway")},
            "dns": form.get("dns"), "search": form.get("search"),
        },
        "users": users_from_form(form),
        "packages": form.get("packages") or "",
        "proxmox": {"node": form.get("px_node"), "template": form.get("px_template") or 0,
                    "cores": form.get("px_cores") or 2, "memory": form.get("px_memory") or 2048,
                    "disk": form.get("px_disk") or "20G", "bridge": form.get("px_bridge") or "",
                    "storage": form.get("px_storage") or ""},
    }


def _proxmox_choices(db: Database) -> dict:
    cfg = proxmox.load_config(db)
    out = {"configured": proxmox.configured(cfg), "nodes": [], "templates": [], "bridges": [], "storages": [],
           "error": "", "cfg": cfg}
    if not out["configured"]:
        return out
    try:
        client = proxmox.ProxmoxClient(cfg, timeout=10)
        out["nodes"] = client.nodes()
        node = cfg.get("node") or (out["nodes"][0] if out["nodes"] else "")
        if node:
            out["templates"] = client.templates(node)
            out["bridges"] = client.bridges(node)
            out["storages"] = client.storages(node)
    except proxmox.ProxmoxError as e:
        out["error"] = str(e)
    return out


def _empty_plan(db: Database, host: dict | None) -> dict:
    profiles = db.list_profiles()
    return {"hostname": (host or {}).get("hostname", ""), "profile": (host or {}).get("profile")
            or (profiles[0]["name"] if profiles else ""), "method": "agent" if host else "proxmox", "mac": "",
            "network": {"interface": "", "vlan": None, "mtu": None, "ipv4": {"mode": "dhcp"}, "ipv6": {"mode": "auto"},
                        "dns": [], "search": []},
            "users": [], "packages": [], "proxmox": {"cores": 2, "memory": 2048, "disk": "20G"}}


# --------------------------------------------------------------------------
# Baupläne
# --------------------------------------------------------------------------

@router.get("/plans", response_class=HTMLResponse)
def plans(request: Request, user: str = Depends(require_web_user), db: Database = Depends(get_db)):
    return render(request, "plans.html", plans=db.list_plans(), summary=hostplan.summary)


@router.get("/plans/new", response_class=HTMLResponse)
def plan_new(request: Request, host_id: str = "", user: str = Depends(web_role("operator")),
             db: Database = Depends(get_db)):
    host = db.get_host(host_id) if host_id else None
    existing = db.plan_for_host(host_id) if host_id else None
    if existing:
        return redirect(f"/plans/{existing['id']}/edit")
    return render(request, "plan_form.html", plan=_empty_plan(db, host), plan_id=None, host=host,
                  profiles=db.list_profiles(), px=_proxmox_choices(db))


@router.get("/plans/{plan_id}/edit", response_class=HTMLResponse)
def plan_edit(request: Request, plan_id: int, user: str = Depends(web_role("operator")),
              db: Database = Depends(get_db)):
    row = db.get_plan(plan_id)
    if not row:
        raise HTTPException(status_code=404)
    host = db.get_host(row["host_id"]) if row["host_id"] else None
    return render(request, "plan_form.html", plan=row["plan"], plan_id=plan_id, host=host,
                  profiles=db.list_profiles(), px=_proxmox_choices(db))


@router.post("/plans", response_class=HTMLResponse)
async def plan_save(request: Request, user: str = Depends(web_role("operator")), db: Database = Depends(get_db)):
    form = await request.form()
    raw = plan_from_form(form)
    plan_id = int(form.get("plan_id") or 0) or None
    host_id = form.get("host_id") or None
    old = db.get_plan(plan_id) if plan_id else None
    if old:
        # Passwort-Hashes behalten, wenn im Formular kein neues Passwort steht
        old_hashes = {u["name"]: u.get("password_hash") for u in old["plan"].get("users") or []}
        for u in raw["users"]:
            if not u.get("password") and not u.get("password_hash") and form.get(f"keep_pw_{u['name']}") == "1":
                u["password_hash"] = old_hashes.get(u["name"]) or ""
    try:
        plan = hostplan.normalize_plan(raw)
        if plan["profile"] and not db.get_profile(plan["profile"]):
            raise hostplan.PlanError("Profil existiert nicht")
        prof = db.get_profile(plan["profile"]) if plan["profile"] else None
        if prof and plan["method"] in ("pxe", "iso") and installers.installer(prof) == "cloud-init":
            raise hostplan.PlanError(f"{prof.get('os_id')}: Installation per PXE/USB wird nicht unterstützt – "
                                     "Proxmox-VM (Cloud-Image) oder bestehende Maschine wählen")
        if plan["method"] == "proxmox" and not proxmox.configured(proxmox.load_config(db)):
            raise hostplan.PlanError("Proxmox ist noch nicht eingerichtet (Provisionierung → Proxmox)")
    except (hostplan.PlanError, ValueError) as e:
        return render(request, "plan_form.html", plan=_rehydrate(raw), plan_id=plan_id,
                      host=db.get_host(host_id) if host_id else None, profiles=db.list_profiles(),
                      px=_proxmox_choices(db), error=str(e))
    if old and old["plan"].get("proxmox", {}).get("vmid") and plan.get("proxmox"):
        plan["proxmox"]["vmid"] = old["plan"]["proxmox"]["vmid"]
    plan_id = db.save_plan(plan, user, plan_id, host_id=host_id)
    db.audit(user, "plan.save", f"{plan['hostname']} ({plan['method']})")
    if old:
        return redirect(f"/plans/{plan_id}", msg="Bauplan gespeichert")
    return _start(request, db, plan_id, plan, user)


def _rehydrate(raw: dict) -> dict:
    """Formularwerte nach einem Validierungsfehler wieder anzeigen."""
    net = raw.get("network") or {}
    raw["network"] = {**net, "dns": [d for d in re.split(r"[\s,;]+", net.get("dns") or "") if d],
                      "search": [d for d in re.split(r"[\s,;]+", net.get("search") or "") if d]}
    raw["packages"] = [p for p in re.split(r"[\s,;]+", raw.get("packages") or "") if p]
    return raw


def _start(request: Request, db: Database, plan_id: int, plan: dict, user: str):
    if plan["method"] == "proxmox":
        proxmox.build_vm_async(db, plan_id)
        return redirect(f"/plans/{plan_id}", msg="VM wird in Proxmox erstellt …")
    if plan["method"] == "pxe":
        db.save_machine(plan["mac"], plan["hostname"], plan["profile"] or None, "Bauplan")
        db.set_machine_reinstall(plan["mac"], True)
        db.plan_log(plan_id, f"PXE: MAC {plan['mac']} vorgemerkt – Maschine per Netzwerk booten")
        return redirect(f"/plans/{plan_id}", msg="Maschine für PXE vorgemerkt")
    if plan["method"] == "iso":
        db.plan_log(plan_id, "USB/ISO: Stick mit dem angezeigten Befehl erstellen")
        return redirect(f"/plans/{plan_id}", msg="Bauplan angelegt")
    db.plan_log(plan_id, "Bestehender Host: Soll-Zustand wird angezeigt, angewendet wird auf Knopfdruck", "verbunden")
    row = db.get_plan(plan_id)
    return redirect(f"/hosts/{row['host_id']}?tab=desired" if row["host_id"] else f"/plans/{plan_id}",
                    msg="Bauplan gespeichert")


@router.get("/plans/{plan_id}", response_class=HTMLResponse)
def plan_detail(request: Request, plan_id: int, user: str = Depends(require_web_user), db: Database = Depends(get_db)):
    row = db.get_plan(plan_id)
    if not row:
        raise HTTPException(status_code=404)
    plan = row["plan"]
    if not row["host_id"] and not row["enroll_token"] and plan["method"] != "agent":
        row["enroll_token"] = db.rearm_plan(plan_id)   # Baupläne aus älteren Versionen
    profile = db.get_profile(plan.get("profile") or "")
    can_operate = has_role((current_user(request) or {}).get("role"), "operator")
    return render(request, "plan.html", row=row, plan=plan, summary=hostplan.summary,
                  installer_net=hostplan.installer_network(plan),
                  users=hostplan.desired_users(profile, plan), packages=hostplan.desired_packages(profile, plan),
                  base=base_url(request), prov=prov_url(request),
                  token=(row["enroll_token"] if can_operate else "<TOKEN>") or "<verbraucht>",
                  global_token=_visible_token(request, db.get_setting("enroll_token")),
                  busy=row["status"] in ("wird erstellt", "geplant") and plan["method"] == "proxmox")


@router.post("/plans/{plan_id}/rebuild")
def plan_rebuild(plan_id: int, user: str = Depends(web_role("operator")), db: Database = Depends(get_db)):
    row = db.get_plan(plan_id)
    if not row or row["plan"]["method"] != "proxmox":
        raise HTTPException(status_code=404)
    if row["status"] in ("wird erstellt",):
        return redirect(f"/plans/{plan_id}", err="VM wird gerade erstellt")
    if not row["enroll_token"] or row["host_id"]:
        _reset_for_reinstall(db, row)
    db.plan_log(plan_id, f"Neuer Versuch durch {user}", "geplant")
    proxmox.build_vm_async(db, plan_id)
    return redirect(f"/plans/{plan_id}", msg="VM wird erstellt …")


def _reset_for_reinstall(db: Database, row: dict) -> None:
    """Neues Einmal-Token; bei Proxmox zusätzlich neue MAC/VM (die alte VM bleibt unangetastet)."""
    db.rearm_plan(row["id"])
    plan = row["plan"]
    if plan["method"] == "proxmox":
        plan["mac"] = ""
        plan.get("proxmox", {}).pop("vmid", None)
        db.execute("UPDATE host_plans SET plan_json = ? WHERE id = ?", (json.dumps(plan), row["id"]))


@router.post("/plans/{plan_id}/reinstall")
def plan_reinstall(plan_id: int, user: str = Depends(web_role("operator")), db: Database = Depends(get_db)):
    """Bauplan erneut verwenden: neues Einmal-Token, Host-Verknüpfung lösen, bei PXE Neuinstallation vormerken."""
    row = db.get_plan(plan_id)
    if not row or row["plan"]["method"] == "agent":
        raise HTTPException(status_code=404)
    if row["plan"]["method"] == "proxmox":
        return plan_rebuild(plan_id, user, db)
    _reset_for_reinstall(db, row)
    msg = "Neues Einmal-Token erzeugt"
    if row["plan"]["method"] == "pxe":
        db.save_machine(row["plan"]["mac"], row["plan"]["hostname"], row["plan"]["profile"] or None, "Bauplan")
        db.set_machine_reinstall(row["plan"]["mac"], True)
        msg += " – Maschine für PXE-Neuinstallation vorgemerkt"
    else:
        msg += " – USB-Stick/ISO mit dem neuen Befehl neu erstellen"
    db.plan_log(plan_id, f"{msg} ({user})")
    db.audit(user, "plan.reinstall", row["hostname"])
    return redirect(f"/plans/{plan_id}", msg=msg)


@router.post("/plans/{plan_id}/delete")
def plan_delete(plan_id: int, user: str = Depends(web_role("operator")), db: Database = Depends(get_db)):
    db.execute("DELETE FROM host_plans WHERE id = ?", (plan_id,))
    db.audit(user, "plan.delete", str(plan_id))
    return redirect("/plans", msg="Bauplan gelöscht (die VM/Maschine selbst bleibt unverändert)")


# --------------------------------------------------------------------------
# Soll-Zustand anwenden (nur auf Knopfdruck)
# --------------------------------------------------------------------------

def desired_context(db: Database, host: dict) -> dict:
    row = db.plan_for_host(host["id"])
    plan = row["plan"] if row else None
    profile = db.get_profile(host.get("profile") or (plan or {}).get("profile") or "")
    return {"plan_row": row, "cmp": hostplan.compare(db, host, profile, plan)}


@router.post("/hosts/{host_id}/apply/{what}")
def host_apply(host_id: str, what: str, user: str = Depends(web_role("operator")), db: Database = Depends(get_db)):
    host = db.get_host(host_id)
    if not host:
        raise HTTPException(status_code=404)
    ctx = desired_context(db, host)
    cmp, row = ctx["cmp"], ctx["plan_row"]
    if what == "packages":
        from .scheduling import update_lock_reason
        if update_lock_reason(host, "install"):
            return redirect(f"/hosts/{host_id}?tab=desired", err=f"Paketänderungen gesperrt: {update_lock_reason(host, 'install')}")
        missing = [p["name"] for p in cmp["packages"] if not p["ok"]]
        if not missing:
            return redirect(f"/hosts/{host_id}?tab=desired", msg="Alle Pakete vorhanden")
        db.create_job(host_id, "install", {"packages": missing}, created_by=user)
        msg = f"Installiere {len(missing)} Paket(e)"
    elif what == "users":
        todo = [u["user"] for u in cmp["users"] if not u["ok"]]
        for u in todo:
            db.create_job(host_id, "user_ensure", u, created_by=user)
        msg = f"{len(todo)} Benutzer werden angelegt/aktualisiert"
    elif what == "network":
        if not row or not row["plan"].get("network"):
            return redirect(f"/hosts/{host_id}?tab=desired", err="Kein Netzwerk im Bauplan")
        db.create_job(host_id, "network_apply", {"network": row["plan"]["network"]}, created_by=user)
        msg = "Netzwerk wird angewendet – bei Verbindungsverlust automatische Rückabwicklung nach 90 s"
    else:
        raise HTTPException(status_code=404)
    db.audit(user, f"desired.apply.{what}", host["hostname"])
    return redirect(f"/hosts/{host_id}?tab=jobs", msg=msg)


# --------------------------------------------------------------------------
# Proxmox-Einstellungen
# --------------------------------------------------------------------------

@router.get("/settings/proxmox", response_class=HTMLResponse)
def proxmox_settings(request: Request, test: str = "", user: str = Depends(web_role("admin")),
                     db: Database = Depends(get_db)):
    cfg = proxmox.load_config(db)
    info = _proxmox_choices(db) if test and proxmox.configured(cfg) else None
    version = ""
    if info and not info["error"]:
        try:
            version = proxmox.ProxmoxClient(cfg, timeout=10).version().get("version", "")
        except proxmox.ProxmoxError as e:
            info["error"] = str(e)
    snippet = proxmox.firstboot_snippet(base_url(request), ca_pem(request))
    return render(request, "proxmox.html", cfg=cfg, info=info, pve_version=version, snippet=snippet)


@router.post("/settings/proxmox")
async def proxmox_save(request: Request, user: str = Depends(web_role("admin")), db: Database = Depends(get_db)):
    form = await request.form()
    cfg = proxmox.load_config(db)
    for key in ("url", "token_id", "tls_mode", "node", "storage", "bridge", "snippet_storage", "snippet_name"):
        if key in form:
            cfg[key] = str(form.get(key) or "").strip()
    if form.get("token_secret"):
        cfg["token_secret"] = str(form.get("token_secret")).strip()
    if "fingerprint" in form:
        cfg["fingerprint"] = str(form.get("fingerprint") or "").strip().upper()
    if "ca_pem" in form:
        cfg["ca_pem"] = str(form.get("ca_pem") or "").strip()
    if cfg["url"] and not cfg["url"].startswith("https://"):
        return redirect("/settings/proxmox", err="URL muss mit https:// beginnen, z. B. https://pve.lan:8006")
    if cfg["token_id"] and not re.match(r"^[^@\s]+@[^!\s]+![A-Za-z0-9_.-]+$", cfg["token_id"]):
        return redirect("/settings/proxmox", err="Token-ID im Format benutzer@realm!tokenname (z. B. root@pam!syschecker)")
    if cfg["tls_mode"] not in ("fingerprint", "ca", "none"):
        cfg["tls_mode"] = "fingerprint"
    if form.get("fetch_fingerprint") == "1" and cfg["url"]:
        try:
            cfg["fingerprint"] = proxmox.ProxmoxClient(cfg, timeout=10).peer_fingerprint()
        except (proxmox.ProxmoxError, OSError) as e:
            return redirect("/settings/proxmox", err=f"Fingerprint nicht abrufbar: {e}")
    proxmox.save_config(db, cfg)
    db.audit(user, "proxmox.config", cfg["url"])
    return redirect("/settings/proxmox?test=1", msg="Gespeichert – Verbindung wird getestet")
