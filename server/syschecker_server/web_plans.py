"""Web-Oberfläche: Host-Baupläne ("Neuer Host"), Soll-Zustand je Host und Proxmox-Einstellungen."""

from __future__ import annotations

import json
import re
import time

from fastapi import APIRouter, Depends, Form, HTTPException, Request
from fastapi.responses import HTMLResponse
from markupsafe import Markup

from . import hostplan, installers, proxmox, safety, usertz, vms
from .db import Database, has_role, normalize_mac
from .deps import current_user, get_db, require_web_user, web_role
from .hostactions import ActionError
from .permissions import require_plan
from .provisioning import base_url, prov_url

from .web import _visible_token, redirect, render, templates
from .plural import count as pl_count

router = APIRouter(include_in_schema=False)

METHODS = {"proxmox": "Proxmox-VM", "pxe": "PXE", "iso": "USB/ISO", "agent": "bestehender Host"}
_STATUS_CLASS = {"verbunden": "ok", "fertig": "ok", "installiert": "warn", "wird erstellt": "warn",
                 "fehlgeschlagen": "crit", "gelöscht": ""}


def plan_status(status: str) -> Markup:
    return Markup('<span class="badge {}">{}</span>').format(_STATUS_CLASS.get(status, ""), status)


templates.env.globals.update(METHODS=METHODS, plan_status=plan_status, ROOT_SSH=hostplan.ROOT_SSH,
                             CPU_TYPES=hostplan.CPU_TYPES)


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
                      "ssh_password": form.get(f"u{i}_sshpw") == "1",
                      "shell": form.get(f"u{i}_shell") or "/bin/bash"})
    return users


def nics_from_form(form) -> list[dict]:
    idx = sorted({int(m.group(1)) for k in form.keys() if (m := re.match(r"^n(\d+)_ipv4_mode$", k))})
    return [{"bridge": form.get(f"n{i}_bridge") or "", "vlan": form.get(f"n{i}_vlan") or None,
             "interface": form.get(f"n{i}_iface") or "", "mac": form.get(f"n{i}_mac") or "",
             "ipv4": {"mode": form.get(f"n{i}_ipv4_mode"), "address": form.get(f"n{i}_ipv4_address") or "",
                      "gateway": form.get(f"n{i}_ipv4_gateway") or ""},
             "ipv6": {"mode": form.get(f"n{i}_ipv6_mode") or "off", "address": form.get(f"n{i}_ipv6_address") or ""}}
            for i in idx]


def _is_admin(request: Request) -> bool:
    return has_role((current_user(request) or {}).get("role"), "admin")


def check_access_rights(admin: bool, new: dict, old: dict | None) -> None:
    """Dienstzugänge im Bauplan ändern nur Admins; alles andere am Bauplan dürfen Operatoren wie bisher."""
    if not admin and (new.get("service_access") or []) != ((old or {}).get("service_access") or []):
        raise PermissionError("Dienstzugänge im Bauplan dürfen nur Admins ändern")


def access_from_form(form) -> list:
    """Dienstzugänge aus den Formularen (Felder a0_name, a0_keys …); geprüft werden sie in serviceaccess."""
    import hashlib

    def lines(key):
        return [v.strip() for v in str(form.get(key) or "").splitlines() if v.strip()]
    out = []
    for i in sorted({int(m.group(1)) for k in form.keys() if (m := re.match(r"^a(\d+)_name$", k))}):
        script = str(form.get(f"a{i}_script") or "").replace("\r\n", "\n")          # so schicken Browser Textfelder
        entry = {"name": str(form.get(f"a{i}_name") or "").strip(), "comment": str(form.get(f"a{i}_comment") or "").strip(),
                 "ssh_keys": lines(f"a{i}_keys"), "from": lines(f"a{i}_from"), "path": str(form.get(f"a{i}_path") or "").strip(),
                 "sudo": form.get(f"a{i}_sudo") == "1", "pass_original_command": form.get(f"a{i}_pass") == "1",
                 "sha256": hashlib.sha256(script.encode("utf-8", "replace")).hexdigest() if script
                 else str(form.get(f"a{i}_sha256") or "").strip().lower(),
                 "script": script, "packages": lines(f"a{i}_packages")}
        if any(v for k, v in entry.items()):                # leer hinzugefügt und nichts eingetragen
            out.append(entry)
    return out


def plan_from_form(form) -> dict:
    return {
        "hostname": form.get("hostname"), "profile": form.get("profile"), "method": form.get("method"),
        "os": form.get("os") or "linux",
        "mac": normalize_mac(form.get("mac") or "") or (form.get("mac") or ""),
        "network": {
            "interface": form.get("iface"), "vlan": form.get("vlan") if form.get("net_mode") == "vlan" else None,
            "mtu": form.get("mtu"),
            "ipv4": {"mode": form.get("ipv4_mode"), "address": form.get("ipv4_address"),
                     "netmask": form.get("ipv4_netmask"), "gateway": form.get("ipv4_gateway")},
            "ipv6": {"mode": form.get("ipv6_mode"), "address": form.get("ipv6_address"),
                     "gateway": form.get("ipv6_gateway")},
            "dns": form.get("dns"), "search": form.get("search"),
            "ipam": {"network_id": form.get("ipam_network"), "label": form.get("ipam_label") or "",
                     "register": form.get("ipam_register") == "1"} if form.get("ipam_network") else None,
            "ipam6": {"network_id": form.get("ipam6_network"), "label": form.get("ipam6_label") or "",
                      "register": form.get("ipam6_register") == "1"} if form.get("ipam6_network") else None,
        },
        "users": users_from_form(form), "service_access": access_from_form(form),
        "extra_nics": nics_from_form(form),
        "packages": [p for v in (form.getlist("packages") if hasattr(form, "getlist") else [form.get("packages") or ""])
                     for p in re.split(r"[\s,;]+", v or "") if p],
        "ntp_servers": form.get("ntp_servers") or "",
        "root": {"ssh": form.get("root_ssh") or "", "password": form.get("root_password") or None,
                 "ssh_keys": form.get("root_keys") or ""},
        "managed": form.get("managed", "1") != "0" or form.get("method") != "proxmox",
        "owner": {"team": form.get("owner_team") or None, "contact": form.get("owner_contact") or "",
                  "location": form.get("owner_location") or "", "notes": form.get("owner_notes") or ""},
        "windows": {"edition": form.get("win_edition") or "server", "domain": bool(form.get("win_domain")),
                    "ou": form.get("win_ou") or "", "local_admins": form.get("win_admins") or "",
                    "rdp": bool(form.get("win_rdp")),
                    "programs": form.getlist("win_programs") if hasattr(form, "getlist") else []},
        "series": {"prefix": form.get("s_prefix") or "", "name": form.get("s_name") or "",
                   "digits": form.get("s_digits") or 2, "count": form.get("s_count") or 1,
                   "start": form.get("s_start") or 0,
                   "number": form.get("s_number") or "", "ip_start": form.get("s_ip_start") or "",
                   "ip_end": form.get("s_ip_end") or form.get("ipv4_range_end") or ""}
        if form.get("name_mode") == "series" else ({} if form.get("name_mode") == "single" else None),
        "proxmox": {"node": form.get("px_node"), "template": form.get("px_template") or 0,
                    "cores": form.get("px_cores") or 2, "memory": form.get("px_memory") or 2048,
                    "disk": form.get("px_disk") or "20G", "bridge": form.get("px_bridge") or "",
                    "storage": form.get("px_storage") or "", "cluster": form.get("px_cluster") or None,
                    "cpu": form.get("px_cpu", "x86-64-v2-AES")},
    }


def _teams(db: Database) -> list[dict]:
    return db.query("SELECT id, name FROM teams ORDER BY name COLLATE NOCASE")


def _cluster_of(request: Request) -> int | None:
    try:
        return int(request.query_params.get("cluster") or 0) or None
    except ValueError:
        return None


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
    return render(request, "plan_form.html", all_teams=_teams(db), plan=_empty_plan(db, host), plan_id=None, host=host,
                  profiles=db.list_profiles(), px=proxmox.choices(db, _cluster_of(request)))


@router.get("/plans/{plan_id}/edit", response_class=HTMLResponse)
def plan_edit(request: Request, plan_id: int, user: str = Depends(web_role("operator")),
              db: Database = Depends(get_db)):
    row = db.get_plan(plan_id)
    if not row:
        raise HTTPException(status_code=404)
    # „host“ = Soll-Zustand einer bestehenden Maschine (Weg „agent“). Ein Bauplan für eine neue Maschine bleibt auch
    # nach dem Verbinden ein Bauplan (Installationsweg, Proxmox, Serie) – sonst würde er beim Speichern umgestellt.
    linked = db.get_host(row["host_id"]) if row["host_id"] else None
    host = linked if row["plan"].get("method") == "agent" else None
    return render(request, "plan_form.html", all_teams=_teams(db), plan=row["plan"], plan_id=plan_id, host=host,
                  linked=linked,
                  profiles=db.list_profiles(), px=proxmox.choices(db, _cluster_of(request) or (row["plan"].get("proxmox") or {}).get("cluster")))


@router.post("/plans", response_class=HTMLResponse)
async def plan_save(request: Request, user: str = Depends(web_role("operator")), db: Database = Depends(get_db)):
    form = await request.form()
    raw = plan_from_form(form)
    plan_id = int(form.get("plan_id") or 0) or None
    host_id = form.get("host_id") or None
    old = db.get_plan(plan_id) if plan_id else None
    require_plan(db, user, old, host_id)
    if old:
        # Passwort-Hashes behalten, wenn im Formular kein neues Passwort steht
        old_hashes = {u["name"]: u.get("password_hash") for u in old["plan"].get("users") or []}
        for u in raw["users"]:
            if not u.get("password") and not u.get("password_hash") and form.get(f"keep_pw_{u['name']}") == "1":
                u["password_hash"] = old_hashes.get(u["name"]) or ""
        old_root = old["plan"].get("root") or {}
        if raw["root"]["ssh"] and not raw["root"]["password"] and form.get("root_password_clear") != "1":
            raw["root"]["password_hash"] = old_root.get("password_hash") or ""
    try:
        if old and not _is_admin(request):       # Dienstzugänge ändern nur Admins – sonst bleiben die bisherigen
            raw["service_access"] = old["plan"].get("service_access") or []
        check_access_rights(_is_admin(request), raw, old["plan"] if old else None)
        if raw.get("series") and not old:
            created = create_series(db, raw, user)
            if len(created) == 1:
                return _start(request, db, created[0][0], created[0][1], user)
            for pid, p in created:
                _start(None, db, pid, p, user)
            return redirect("/plans", msg=f"{len(created)} Hosts der Serie angelegt: "
                            + ", ".join(p["hostname"] for _, p in created))
        series_info = None
        if old and raw.get("series"):            # Bearbeiten: Hostname aus Präfix + Name + Nummer
            from . import series as series_mod
            series_info = series_mod.edit_info(db, raw["series"], old, raw.get("method") or "agent",
                                               raw.get("os") or "linux")
            raw["hostname"] = series_mod.hostname(series_info, series_info["number"])
        wanted_series = raw.pop("series", None)
        plan = prepare_plan(db, raw)
    except PermissionError as e:
        raise HTTPException(status_code=403, detail=str(e))
    except (hostplan.PlanError, ValueError) as e:
        return render(request, "plan_form.html", all_teams=_teams(db), plan=_rehydrate(raw), plan_id=plan_id,
                      host=db.get_host(host_id) if host_id else None, profiles=db.list_profiles(),
                      px=proxmox.choices(db, int(form.get("px_cluster") or 0) or None), error=str(e))
    note = keep_vm_location(db, old, plan) if old else ""
    if old:
        for key in ("reference", "order_template", "series"):   # Bestelldaten und Serie behalten
            if old["plan"].get(key) is not None:
                plan[key] = old["plan"][key]
        if series_info:
            plan["series"] = series_info
        elif wanted_series == {}:                # „Einzelner Host“ gewählt: nicht mehr Teil einer Serie
            plan.pop("series", None)
    plan_id = db.save_plan(plan, user, plan_id, host_id=host_id)
    owner_to_host(db, plan_id, plan, host_id or (old or {}).get("host_id"))
    db.audit(user, "plan.save", f"{plan['hostname']} ({plan['method']})")
    if old:
        return redirect(f"/plans/{plan_id}", msg="Bauplan gespeichert" + (f" – {note}" if note else ""))
    return _start(request, db, plan_id, plan, user)


def keep_vm_location(db: Database, old: dict, plan: dict) -> str:
    """Bauplan mit vorhandener VM speichern: Umgebung, Node und VMID bleiben (sonst zeigte die VMID auf eine fremde
    VM). Ein anderes Template gilt beim nächsten „Neu aufsetzen“ – das steht im Protokoll und in der Meldung."""
    opx = (old.get("plan") or {}).get("proxmox") or {}
    if not opx.get("vmid") or not plan.get("proxmox"):
        return ""
    for key in ("vmid", "cluster", "node", "built_template"):
        if opx.get(key) is not None:
            plan["proxmox"][key] = opx.get(key)
    built = opx.get("built_template") or opx.get("template")
    if str(plan["proxmox"].get("template") or "") != str(opx.get("template") or ""):
        msg = (f"Template geändert: {opx.get('template')} → {plan['proxmox'].get('template')}. Die vorhandene VM "
               f"{opx['vmid']} läuft weiter mit Template {built} – „Neu aufsetzen“ erstellt sie mit dem neuen Template")
        db.plan_log(old["id"], msg)
        return msg
    return ""


def profile_template(db: Database, raw: dict) -> None:
    """Proxmox-VM ohne gewähltes Template: das im Profil für diese Umgebung hinterlegte nehmen (Vorauswahl).
    Ein im Bauplan ausdrücklich gewähltes Template bleibt – das Profil gibt nur den Standard vor."""
    px = raw.get("proxmox")
    if raw.get("method") != "proxmox" or not isinstance(px, dict) or not raw.get("profile"):
        return
    if str(px.get("template") or "0").strip() not in ("", "0"):
        return
    cluster = px.get("cluster") or (proxmox.get_cluster(db) or {}).get("id")
    vmid = hostplan.profile_template(db.get_profile(raw["profile"]), cluster)
    if vmid:
        px["template"] = vmid


CLONE_LOG_RE = re.compile(r"Klone Template (\d+) auf (\S+) als VM (\d+)")


def release_plan_jobs(db: Database) -> int:
    """Einmalig beim Start: Einrichtungs-Jobs neuer Maschinen (Bauplan), die noch auf ein Wartungsfenster warten,
    sofort ausliefern – neue Maschinen werden komplett fertig gebaut (bis 0.12 warteten Updates und Neustart)."""
    return db.execute("UPDATE jobs SET immediate = 1 WHERE status = 'pending' AND created_by = 'bauplan' "
                      "AND immediate = 0").rowcount


def repair_converted_plans(db: Database) -> int:
    """Reparatur (einmalig beim Start): Bis 0.12 stellte „Bearbeiten“ einen schon verbundenen Bauplan auf den Weg
    „bestehende Maschine“ um – Proxmox-Angaben und damit „Weitere Hosts“, „Neu aufsetzen“ gingen verloren. Solche
    Baupläne erkennt man am Protokoll („Klone Template … als VM …“); Template, Node, VMID und Größe kommen aus dem
    Protokoll und der VM in Proxmox zurück. -> Anzahl reparierter Baupläne"""
    fixed = 0
    for row in db.query("SELECT id, hostname, plan_json, log FROM host_plans WHERE method = 'agent'"):
        found = CLONE_LOG_RE.findall(row["log"] or "")
        if not found:
            continue
        template, node, vmid = found[-1]
        plan = json.loads(row["plan_json"])
        vm = db.one("SELECT * FROM proxmox_vms WHERE vmid = ? AND (plan_id = ? OR name = ?) ORDER BY plan_id = ? DESC",
                    (int(vmid), row["id"], row["hostname"], row["id"])) or {}
        plan["method"] = "proxmox"
        plan["proxmox"] = {
            "node": vm.get("node") or node, "template": int(template), "vmid": int(vmid),
            "cluster": vm.get("cluster_id"), "built_template": int(template),
            "cores": int(vm.get("maxcpu") or 2), "memory": int((vm.get("maxmem") or 2048 * 1048576) // 1048576),
            "disk": f"{max(1, round((vm.get('maxdisk') or 20 * 1024 ** 3) / 1024 ** 3))}G",
            "bridge": "", "storage": "", "cpu": "x86-64-v2-AES"}
        db.execute("UPDATE host_plans SET method = 'proxmox', plan_json = ? WHERE id = ?", (json.dumps(plan), row["id"]))
        db.plan_log(row["id"], f"Repariert: Bauplan war durch „Bearbeiten“ auf „bestehende Maschine“ umgestellt – "
                               f"wieder Proxmox-VM (Template {template}, VM {vmid}). Größe, Bridge und Storage bitte "
                               f"unter „Bearbeiten“ prüfen.")
        fixed += 1
    return fixed


def owner_to_host(db: Database, plan_id: int, plan: dict, host_id: str | None) -> None:
    """Bauplan mit schon verbundenem Host: geänderte Verantwortung gleich übernehmen (neue Maschinen bekommen sie,
    sobald sich ihr Agent meldet)."""
    if host_id:
        changed = hostplan.apply_owner(db, plan, host_id)
        if changed:
            db.plan_log(plan_id, "Verantwortlich übernommen: " + ", ".join(changed))


def create_series(db: Database, raw: dict, user: str, count: int | None = None) -> list[tuple[int, dict]]:
    """Mehrere Baupläne einer Serie anlegen (Formular, API, „Weitere Hosts“): alle prüfen, dann alle speichern –
    ein Fehler bei einem legt keinen an. -> [(Bauplan-ID, Bauplan)]; gestartet wird danach mit _start."""
    from . import series as series_mod
    ser = series_mod.normalize(raw.get("series"), raw.get("method") or "agent", raw.get("os") or "linux")
    if not ser:
        raise hostplan.PlanError("Serie: Name angeben (z. B. ws für lxws01, lxws02 …)")
    raws = series_mod.expand(db, raw, ser, count)
    plans = []
    for r in raws:
        info = r.pop("series")
        try:
            plan = prepare_plan(db, r)
        except (hostplan.PlanError, ValueError) as e:
            raise hostplan.PlanError(f"{r['hostname']}: {e}") from None
        plan["series"] = info
        plans.append(plan)
    out = []
    for plan in plans:
        pid = db.save_plan(plan, user)
        db.plan_log(pid, f"Serie {plan['series']['prefix']}{plan['series']['name']}: Nummer "
                         f"{plan['series']['number']}" + (f", IP aus dem Bereich {plan['series']['ip_start']}–"
                                                          f"{plan['series']['ip_end']}" if plan['series']['ip_end'] else ""))
        db.audit(user, "plan.save", f"{plan['hostname']} ({plan['method']}, Serie)")
        out.append((pid, plan))
    return out


def prepare_plan(db: Database, raw: dict) -> dict:
    """Bauplan prüfen (Formular und API): Profil-Vorgaben, Katalog, Windows-Regeln, Proxmox eingerichtet.
    Wirft hostplan.PlanError oder ValueError mit verständlicher Meldung."""
    if raw.get("profile"):
        hostplan.with_profile_defaults(raw, db.get_profile(raw["profile"]))
    if raw.get("os") == "windows":
        raw["profile"] = ""                       # sonst gelten Profile (Pakete, Benutzer …) nur für Linux
    profile_template(db, raw)
    plan = hostplan.normalize_plan(raw)
    from . import pkgcatalog, windows
    pkgcatalog.check(db, plan["packages"], "Bauplan")
    if plan["os"] == "windows":
        windows.resolve_programs(db, plan["windows"]["programs"])
        if plan["windows"]["domain"] and not windows.domain_ready(windows.config(db)):
            raise hostplan.PlanError("Domänenbeitritt: zuerst unter Verwaltung → Windows Domäne und "
                                     "Beitrittskonto (mit Passwort) hinterlegen")
    if plan["profile"] and not db.get_profile(plan["profile"]):
        raise hostplan.PlanError("Profil existiert nicht")
    if plan["owner"].get("team"):
        from . import teams
        team = teams.get_team(db, plan["owner"]["team"])
        if not team:
            raise hostplan.PlanError(f"Verantwortlich: Team „{plan['owner']['team']}“ gibt es nicht")
        plan["owner"]["team"] = team["id"]
    prof = db.get_profile(plan["profile"]) if plan["profile"] else None
    conflicts = hostplan.plan_conflicts(prof, plan)
    if conflicts:
        raise hostplan.PlanError("; ".join(conflicts))
    # Pakete, die schon aus dem Profil kommen, nicht doppelt im Bauplan führen
    if prof:
        have = set(hostplan.desired_packages(prof, None))
        plan["packages"] = [p for p in plan.get("packages") or [] if p not in have]
    if prof and plan["method"] in ("pxe", "iso") and installers.installer(prof) == "cloud-init":
        raise hostplan.PlanError(f"{prof.get('os_id')}: Installation per PXE/USB wird nicht unterstützt – "
                                 "Proxmox-VM (Cloud-Image) oder bestehende Maschine wählen")
    if plan["method"] == "proxmox" and not proxmox.configured(proxmox.load_config(db, plan["proxmox"]["cluster"])):
        raise hostplan.PlanError("Proxmox ist noch nicht eingerichtet (Verwaltung → Proxmox-Umgebungen)")
    return plan


def _rehydrate(raw: dict) -> dict:
    """Formularwerte nach einem Validierungsfehler wieder anzeigen."""
    net = raw.get("network") or {}
    raw["network"] = {**net, "dns": [d for d in re.split(r"[\s,;]+", net.get("dns") or "") if d],
                      "search": [d for d in re.split(r"[\s,;]+", net.get("search") or "") if d]}
    pk = raw.get("packages") or []
    raw["packages"] = [p for v in ([pk] if isinstance(pk, str) else pk) for p in re.split(r"[\s,;]+", v) if p]
    if isinstance(raw.get("ntp_servers"), str):
        raw["ntp_servers"] = [p for p in re.split(r"[\s,;]+", raw["ntp_servers"]) if p]
    raw["extra_nics"] = [dict(n, net={"ipv4": n.get("ipv4"), "ipv6": n.get("ipv6")}) for n in raw.get("extra_nics") or []]
    win = raw.get("windows") or {}
    if isinstance(win.get("local_admins"), str):
        win["local_admins"] = [a.strip() for a in re.split(r"[\n,;]+", win["local_admins"]) if a.strip()]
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


def provision_steps(phase: dict, waited: int) -> list[str]:
    """Zustand der vier Schritte einer Proxmox-Bereitstellung: done | wait (läuft gerade) | fail | todo.
    waited = Sekunden seit der letzten Meldung."""
    reached = [True, phase["firstboot"] or phase["fetched"] or phase["connected"],
               phase["fetched"] or phase["connected"], phase["connected"]]
    out, current = [], True
    for i, ok in enumerate(reached):
        if ok:
            out.append("done")
        elif current:
            late = phase["failed"] if i >= 2 else False
            late = late or waited > (600 if i == 3 and phase["fetched"] else 300)
            out.append("fail" if late else "wait")
            current = False
        else:
            out.append("todo")
    return out


@router.get("/plans/{plan_id}/live")
def plan_live(plan_id: int, user: str = Depends(require_web_user), db: Database = Depends(get_db)):
    """Status und Protokoll für die Live-Anzeige auf der Bauplan-Seite (ohne Neuladen)."""
    row = db.get_plan(plan_id)
    if not row:
        raise HTTPException(status_code=404)
    return {"status": row["status"], "status_html": str(plan_status(row["status"])),
            "log": usertz.log_text(row["log"], row["created_at"]) or "noch keine Einträge", "host_id": row["host_id"]}


@router.get("/plans/series-preview")
def plan_series_preview(prefix: str = "", name: str = "", digits: int = 2, count: int = 1, start: str = "",
                        ip_start: str = "", ip_end: str = "", method: str = "proxmox", os: str = "linux",
                        user: str = Depends(web_role("operator")), db: Database = Depends(get_db)):
    """Vorschau im Formular: welche Namen und IPs die Serie bekäme (legt nichts an)."""
    from . import series
    try:
        ser = series.normalize({"prefix": prefix, "name": name, "digits": digits, "count": count, "start": start,
                                "ip_end": ip_end},
                               method, os)
        if not ser:
            return {"items": [], "error": ""}
        return {"items": series.preview(db, ser, ip_start if ip_end else ""), "error": ""}
    except hostplan.PlanError as e:
        return {"items": [], "error": str(e)}


@router.post("/plans/{plan_id}/more")
def plan_more(plan_id: int, count: int = Form(1), user: str = Depends(web_role("operator")),
              db: Database = Depends(get_db)):
    """Weitere Hosts derselben Serie: gleicher Bauplan, nächste Nummer(n), nächste freie IP(s)."""
    from . import series
    row = db.get_plan(plan_id)
    if not row:
        raise HTTPException(status_code=404)
    ser = series.from_plan(row["plan"])
    if not ser:
        return redirect(f"/plans/{plan_id}", err="Dieser Bauplan gehört zu keiner Serie")
    raw = series.clone_raw(row["plan"])
    raw["series"] = dict(ser, count=count)
    try:
        created = create_series(db, raw, user)
    except (hostplan.PlanError, ValueError) as e:
        return redirect(f"/plans/{plan_id}", err=str(e))
    for pid, p in created:
        _start(None, db, pid, p, user)
    if len(created) == 1:
        return redirect(f"/plans/{created[0][0]}", msg=f"{created[0][1]['hostname']} wird erstellt")
    return redirect("/plans", msg=f"{len(created)} Hosts der Serie angelegt: " + ", ".join(p["hostname"] for _, p in created))


@router.get("/plans/{plan_id}", response_class=HTMLResponse)
def plan_detail(request: Request, plan_id: int, user: str = Depends(require_web_user), db: Database = Depends(get_db)):
    row = db.get_plan(plan_id)
    if not row:
        raise HTTPException(status_code=404)
    plan = row["plan"]
    profile = db.get_profile(plan.get("profile") or "")
    can_operate = has_role((current_user(request) or {}).get("role"), "operator")
    # Hat die VM seit dem letzten Start install.sh geladen? (Protokoll ist deutsch gespeichert – Abgleich hier,
    # nicht im Template, dessen Texte beim Kompilieren übersetzt werden)
    since_start = (row["log"] or "").split("gestartet (MAC")[-1]
    fetched = "install.sh geladen" in since_start
    # Schritte der Proxmox-Bereitstellung seit dem letzten Start der VM: erster Start (Meldung des Firstboot-Skripts),
    # install.sh geladen, Fehler in der VM, Agent registriert
    phase = {"started": "gestartet (MAC" in (row["log"] or ""),
             "firstboot": "Firstboot: VM hat den ersten Start erreicht" in since_start,
             "fetched": fetched, "failed": "Firstboot: FEHLER in der VM" in since_start,
             "connected": bool(row["host_id"]),
             "gateway_warn": "Warnung: Gateway" in since_start}
    phase["steps"] = provision_steps(phase, int(time.time()) - row["updated_at"])
    # Läuft auf der Maschine das System, das das Profil verlangt? Sonst stammt die VM aus einem falschen Template
    os_mismatch = None
    host = db.get_host(row["host_id"]) if row.get("host_id") else None
    if host and profile and profile.get("os_version") and host.get("os_version"):
        from .drift import same_os_version
        if not same_os_version(host["os_version"], profile["os_version"]):
            os_mismatch = {"have": host.get("os_pretty") or host["os_version"], "want": profile["os_version"]}
    from .teams import get_team
    owner_team = get_team(db, (plan.get("owner") or {}).get("team")) if (plan.get("owner") or {}).get("team") else None
    return render(request, "plan.html", row=row, plan=plan, summary=hostplan.summary, install_fetched=fetched,
                  owner_team=owner_team,
                  phase=phase, os_mismatch=os_mismatch,
                  installer_net=hostplan.installer_network(plan),
                  users=hostplan.desired_users(profile, plan), packages=hostplan.desired_packages(profile, plan),
                  base=base_url(request), prov=prov_url(request),
                  token=(row["enroll_token"] if can_operate else "<TOKEN>") or "<verbraucht>",
                  global_token=_visible_token(request, db.get_setting("enroll_token")),
                  safety=safety.config(db))


def rebuild_plan(db: Database, plan_id: int, confirm_name: str, backup: bool, user: str,
                 may_replace: bool = True) -> str:
    """Proxmox-Bauplan neu aufsetzen (Web und API). -> Meldung; wirft hostactions.ActionError."""
    row = db.get_plan(plan_id)
    if not row or row["plan"]["method"] != "proxmox":
        raise ActionError("Bauplan nicht gefunden oder keine Proxmox-VM", 404)
    if row["status"] in ("wird erstellt",) or proxmox.is_building(db, plan_id):
        raise ActionError("VM wird gerade erstellt", 409)
    old_vm = None
    # bestehende Maschine (VM erstellt, mit oder ohne verbundenen Agent): komplett neu aufsetzen = alte VM (nach
    # Wunsch gesichert) löschen, Host entfernen, nach dem Bauplan neu bauen – nie eine zweite VM daneben
    replace = row["status"] in ("installiert", "verbunden") and bool((row["plan"].get("proxmox") or {}).get("vmid")
                                                                     or row.get("host_id"))
    if replace and not may_replace:
        raise ActionError("Eine bestehende Maschine komplett neu aufsetzen dürfen nur Admins (alle Daten gehen verloren)",
                          403)
    if replace and confirm_name.strip() != row["plan"]["hostname"]:
        raise ActionError("Zum Löschen und Neu-Aufsetzen den Namen der VM exakt eingeben – die Daten auf der VM "
                          "gehen verloren")
    if row["status"] in ("fehlgeschlagen", "geplant") or replace:
        try:
            old_vm = vms.plan_vm(db, row["plan"])
        except proxmox.ProxmoxError as e:
            raise ActionError(f"Proxmox nicht erreichbar: {e}", 502)
    if old_vm or replace:
        # alte bzw. halb erstellte VM zuerst löschen, sonst bleibt sie verwaist liegen
        with_backup = replace and bool(backup) and bool(old_vm)
        if not vms.rebuild(db, old_vm, plan_id, row.get("host_id"), user, backup=with_backup):
            raise ActionError("VM wird gerade erstellt", 409)
        what = f"VM {old_vm['vmid']}" if old_vm else "VM (in Proxmox nicht mehr vorhanden)"
        db.audit(user, "vm.rebuild", f"Bauplan #{plan_id}: {what}{' mit Backup' if with_backup else ''}")
        if not old_vm:
            return "Die alte VM gibt es in Proxmox nicht mehr – VM wird nach dem Bauplan neu erstellt …"
        return f"Alte VM {old_vm['vmid']} wird {'gesichert, ' if with_backup else ''}gelöscht und neu erstellt …"
    if not row["enroll_token"] or row["host_id"]:
        reset_for_reinstall(db, row)
    db.plan_log(plan_id, f"Neuer Versuch durch {user}", "geplant")
    if not proxmox.build_vm_async(db, plan_id):
        raise ActionError("VM wird gerade erstellt", 409)
    return "VM wird erstellt …"


@router.post("/plans/{plan_id}/rebuild")
def plan_rebuild(request: Request, plan_id: int, confirm_name: str = Form(""), backup: str = Form(""),
                 user: str = Depends(web_role("operator")), db: Database = Depends(get_db)):
    admin = has_role((current_user(request) or {}).get("role"), "admin")
    return _plan_redirect(plan_id, lambda: rebuild_plan(db, plan_id, confirm_name, bool(backup), user, admin))


def _plan_redirect(plan_id: int, action):
    try:
        msg = action()
    except ActionError as e:
        if e.status == 404:
            raise HTTPException(status_code=404)
        return redirect(f"/plans/{plan_id}", err=str(e))
    return redirect(f"/plans/{plan_id}", msg=msg)


def reset_for_reinstall(db: Database, row: dict) -> None:
    """Neues Einmal-Token; bei Proxmox zusätzlich neue MAC/VM (die alte VM bleibt unangetastet)."""
    db.rearm_plan(row["id"])
    plan = row["plan"]
    if plan["method"] == "proxmox":
        plan["mac"] = ""
        plan.get("proxmox", {}).pop("vmid", None)
        db.execute("UPDATE host_plans SET plan_json = ? WHERE id = ?", (json.dumps(plan), row["id"]))


def reinstall_plan(db: Database, plan_id: int, user: str) -> str:
    """Bauplan erneut verwenden: neues Einmal-Token, Host-Verknüpfung lösen, bei PXE Neuinstallation vormerken.
    -> Meldung; wirft hostactions.ActionError."""
    row = db.get_plan(plan_id)
    if not row or row["plan"]["method"] == "agent":
        raise ActionError("Bauplan nicht gefunden oder bestehender Host", 404)
    if row["plan"]["method"] == "proxmox":
        raise ActionError("Proxmox-VMs: „Komplett neu aufsetzen“ verwenden (löscht die alte VM und baut sie neu)", 400)
    require_plan(db, user, row)
    reset_for_reinstall(db, row)
    msg = "Neues Einmal-Token erzeugt"
    if row["plan"]["method"] == "pxe":
        db.save_machine(row["plan"]["mac"], row["plan"]["hostname"], row["plan"]["profile"] or None, "Bauplan")
        db.set_machine_reinstall(row["plan"]["mac"], True)
        msg += " – Maschine für PXE-Neuinstallation vorgemerkt"
    else:
        msg += " – USB-Stick/ISO mit dem neuen Befehl neu erstellen"
    db.plan_log(plan_id, f"{msg} ({user})")
    db.audit(user, "plan.reinstall", row["hostname"])
    return msg


@router.post("/plans/{plan_id}/reinstall")
def plan_reinstall(plan_id: int, user: str = Depends(web_role("operator")), db: Database = Depends(get_db)):
    return _plan_redirect(plan_id, lambda: reinstall_plan(db, plan_id, user))


@router.post("/plans/{plan_id}/delete")
def plan_delete(plan_id: int, user: str = Depends(web_role("operator")), db: Database = Depends(get_db)):
    require_plan(db, user, db.get_plan(plan_id))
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


APPLY_WHAT = ("packages", "users", "service_access", "network")


def apply_desired(db: Database, host: dict, what: str, user: str) -> dict:
    """Soll-Zustand (packages | users | service_access | network) anwenden. -> {"message", "job_ids", "unchanged"};
    wirft hostactions.ActionError."""
    host_id = host["id"]
    ctx = desired_context(db, host)
    cmp, row = ctx["cmp"], ctx["plan_row"]
    job_ids: list[int] = []
    if what == "packages":
        from .scheduling import update_lock_reason
        if update_lock_reason(host, "install"):
            raise ActionError(f"Paketänderungen gesperrt: {update_lock_reason(host, 'install')}", 409)
        missing = [p["name"] for p in cmp["packages"] if not p["ok"]]
        if not missing:
            return {"message": "Alle Pakete vorhanden", "job_ids": [], "unchanged": True}
        from . import pkgcatalog
        try:
            pkgcatalog.check(db, missing, "Fehlende Pakete")
        except ValueError as e:
            raise ActionError(str(e))
        job_ids.append(db.create_job(host_id, "install", {"packages": missing}, created_by=user))
        msg = f"Installiere {pl_count(len(missing), 'Paket|Pakete')}"
    elif what == "users":
        todo = [u["user"] for u in cmp["users"] if not u["ok"]]
        for u in todo:
            job_ids.append(db.create_job(host_id, "user_ensure", u, created_by=user))
        pw_users = [u["user"]["name"] for u in cmp["users"] if u["user"].get("ssh_password")]
        if pw_users:
            job_ids.append(db.create_job(host_id, "ssh_password", {"mode": "users", "users": pw_users},
                                         created_by=user))
        msg = f"{len(todo)} Benutzer werden angelegt/aktualisiert"
    elif what == "service_access":
        from . import serviceaccess
        job_ids = serviceaccess.apply_desired(db, host, cmp["service_access"], user)
        if not job_ids:
            return {"message": "Alle Dienstzugänge sind eingerichtet", "job_ids": [], "unchanged": True}
        msg = f"{pl_count(len(job_ids), 'Dienstzugang wird|Dienstzugänge werden')} eingerichtet"
    elif what == "network":
        if not row or not row["plan"].get("network"):
            raise ActionError("Kein Netzwerk im Bauplan", 409)
        hostplan.ensure_network_agent(db, host, user)
        job_ids.append(db.create_job(host_id, "network_apply", {"network": hostplan.agent_network(row["plan"])},
                                     created_by=user))
        msg = "Netzwerk wird angewendet – bei Verbindungsverlust automatische Rückabwicklung nach 90 s"
    else:
        raise ActionError("Unbekannt – packages, users, service_access oder network", 404)
    db.audit(user, f"desired.apply.{what}", host["hostname"])
    return {"message": msg, "job_ids": job_ids, "unchanged": False}


@router.post("/hosts/{host_id}/apply/{what}")
def host_apply(request: Request, host_id: str, what: str, user: str = Depends(web_role("operator")),
               db: Database = Depends(get_db)):
    host = db.get_host(host_id)
    if not host:
        raise HTTPException(status_code=404)
    if what == "service_access" and not _is_admin(request):
        raise HTTPException(status_code=403, detail="Dienstzugänge dürfen nur Admins einrichten")
    from .permissions import require_host
    require_host(db, user, host_id)
    try:
        res = apply_desired(db, host, what, user)
    except ActionError as e:
        if e.status == 404:
            raise HTTPException(status_code=404)
        return redirect(f"/hosts/{host_id}?tab=desired", err=str(e))
    if res["unchanged"]:
        return redirect(f"/hosts/{host_id}?tab=desired", msg=res["message"])
    return redirect(f"/hosts/{host_id}?tab=jobs", msg=res["message"])
