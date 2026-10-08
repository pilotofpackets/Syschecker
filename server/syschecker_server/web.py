"""Web-Oberfläche (serverseitig gerendert, ohne JavaScript-Framework)."""

from __future__ import annotations

import re
import time
from collections import Counter, defaultdict
from datetime import datetime
from pathlib import Path
from urllib.parse import quote

from fastapi import APIRouter, Depends, Form, HTTPException, Request
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.templating import Jinja2Templates

from . import __version__, drift, installers, notify
from .api import PROFILE_NAME_RE, host_status, select_hosts, validate_job
from .cryptutil import is_crypt_hash, sha512_crypt
from .db import JOB_TYPES, ROLES, Database, has_role, normalize_mac
from .deps import SESSION_COOKIE, current_user, get_db, get_settings, require_web_user, web_role
from .provisioning import HOSTNAME_RE, base_url, default_profile_name
from .security import hash_password, sign_session, verify_password

router = APIRouter(include_in_schema=False)
templates = Jinja2Templates(directory=str(Path(__file__).parent / "templates"))


# --------------------------------------------------------------------------
# Template-Filter
# --------------------------------------------------------------------------

def _ago(ts: int | None) -> str:
    if not ts:
        return "nie"
    diff = int(time.time() - ts)
    if diff < 60:
        return "gerade eben"
    if diff < 3600:
        return f"vor {diff // 60} min"
    if diff < 86400:
        return f"vor {diff // 3600} h"
    return f"vor {diff // 86400} d"


def _dt(ts: int | None) -> str:
    return datetime.fromtimestamp(ts).strftime("%d.%m.%Y %H:%M") if ts else "–"


def _bytes(n: int | None) -> str:
    n = float(n or 0)
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if n < 1024:
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024
    return f"{n:.1f} PB"


def _duration(seconds: int | None) -> str:
    s = int(seconds or 0)
    d, s = divmod(s, 86400)
    h, s = divmod(s, 3600)
    return f"{d} d {h} h" if d else f"{h} h {s // 60} min"


templates.env.filters.update(ago=_ago, dt=_dt, bytes=_bytes, duration=_duration, urlq=lambda s: quote(str(s), safe=""))
templates.env.globals.update(JOB_TYPES=JOB_TYPES, version=__version__)


def render(request: Request, template: str, **ctx) -> HTMLResponse:
    if "user" not in ctx:
        ctx["user"] = current_user(request)
    role = (ctx["user"] or {}).get("role")
    ctx["can"] = lambda required: has_role(role, required)
    ctx["ROLES"] = ROLES
    ctx.setdefault("flash", request.query_params.get("msg"))
    ctx.setdefault("error", request.query_params.get("err"))
    return templates.TemplateResponse(request, template, ctx)


def _visible_token(request: Request, token: str | None) -> str:
    """Tokens sind Geheimnisse: nur Admins sehen sie im Klartext."""
    user = current_user(request) or {}
    return (token or "") if has_role(user.get("role"), "admin") else "<TOKEN>"


def redirect(url: str, msg: str | None = None, err: str | None = None) -> RedirectResponse:
    sep = "&" if "?" in url else "?"
    if msg:
        url += f"{sep}msg={quote(msg)}"
    elif err:
        url += f"{sep}err={quote(err)}"
    return RedirectResponse(url, status_code=303)


# --------------------------------------------------------------------------
# Login
# --------------------------------------------------------------------------

@router.get("/login", response_class=HTMLResponse)
def login_form(request: Request, next: str = "/"):
    return render(request, "login.html", next=next, user=None)


@router.post("/login")
def login(request: Request, username: str = Form(...), password: str = Form(...), next: str = Form("/"),
          db: Database = Depends(get_db), settings=Depends(get_settings)):
    row = db.get_user(username.strip())
    if not row or row["disabled"] or not verify_password(password, row["password_hash"]):
        time.sleep(1)
        db.audit(username.strip()[:64], "login.failed", request.client.host if request.client else "")
        return render(request, "login.html", next=next, user=None, error="Benutzername oder Passwort falsch")
    db.touch_login(row["username"])
    db.audit(row["username"], "login", request.client.host if request.client else "")
    target = next if next.startswith("/") and not next.startswith("//") else "/"
    resp = RedirectResponse(target, status_code=303)
    resp.set_cookie(SESSION_COOKIE, sign_session(f"{row['username']}:{row['session_gen']}",
                                                 request.app.state.session_secret),
                    httponly=True, samesite="strict", secure=settings.secure_cookies, max_age=12 * 3600)
    return resp


@router.post("/logout")
def logout():
    resp = RedirectResponse("/login", status_code=303)
    resp.delete_cookie(SESSION_COOKIE)
    return resp


# --------------------------------------------------------------------------
# Übersicht
# --------------------------------------------------------------------------

@router.get("/", response_class=HTMLResponse)
def dashboard(request: Request, user: str = Depends(require_web_user), db: Database = Depends(get_db),
              settings=Depends(get_settings)):
    now = int(time.time())
    hosts = db.list_hosts()
    for h in hosts:
        h["status"] = host_status(h, settings.offline_after)
        h["issues"] = drift.host_issues(db, h, settings.offline_after, now)
        h["drift_count"] = sum(1 for i in h["issues"] if i["kind"] in drift.DRIFT_KINDS)
    stats = {
        "total": len(hosts),
        "online": sum(1 for h in hosts if h["status"] == "online"),
        "offline": sum(1 for h in hosts if h["status"] == "offline"),
        "updates": sum(1 for h in hosts if h["update_count"]),
        "security": sum(1 for h in hosts if h["security_count"]),
        "reboot": sum(1 for h in hosts if h["reboot_required"]),
        "drift": sum(1 for h in hosts if h["drift_count"]),
        "pending_jobs": db.one("SELECT COUNT(*) AS n FROM jobs WHERE status IN ('pending', 'running')")["n"],
        "below_min": db.one("SELECT COUNT(DISTINCT host_id) AS n FROM min_version_hits")["n"],
        "containers": sum(h["container_count"] or 0 for h in hosts),
        "container_problems": sum(h["container_problems"] or 0 for h in hosts),
        "container_updates": sum(h["container_updates"] or 0 for h in hosts),
    }
    os_dist = Counter(h["os_pretty"] or "unbekannt" for h in hosts)
    return render(request, "dashboard.html", hosts=hosts, stats=stats, os_dist=os_dist.most_common(),
                  profiles=db.list_profiles())


@router.post("/bulk")
def bulk_job(request: Request, target: str = Form(...), type: str = Form(...), profile: str = Form(""),
             packages: str = Form(""), security_only: str = Form(""), user: str = Depends(web_role("operator")),
             db: Database = Depends(get_db)):
    try:
        params = validate_job(type, {"packages": packages, "security_only": bool(security_only)})
        hosts = select_hosts(db, target, profile or None)
    except ValueError as e:
        return redirect("/", err=str(e))
    for h in hosts:
        db.create_job(h["id"], type, params, created_by=user)
    db.audit(user, "job.bulk", f"{type} auf {len(hosts)} Host(s), Auswahl {target}")
    return redirect("/jobs", msg=f"{len(hosts)} Job(s) angelegt: {JOB_TYPES[type]}")


# --------------------------------------------------------------------------
# Hosts
# --------------------------------------------------------------------------

def _host(db: Database, host_id: str) -> dict:
    host = db.get_host(host_id)
    if not host:
        raise HTTPException(status_code=404, detail="Host nicht gefunden")
    return host


@router.get("/hosts/{host_id}", response_class=HTMLResponse)
def host_detail(request: Request, host_id: str, tab: str = "overview", q: str = "",
                user: str = Depends(require_web_user), db: Database = Depends(get_db),
                settings=Depends(get_settings)):
    host = _host(db, host_id)
    host["status"] = host_status(host, settings.offline_after)
    ctx: dict = {"host": host, "tab": tab, "q": q, "profiles": db.list_profiles()}
    ctx["issues"] = drift.host_issues(db, host, settings.offline_after, int(time.time()))
    ctx["updates"] = db.query("SELECT * FROM updates WHERE host_id = ? ORDER BY security DESC, name", (host_id,))
    ctx["jobs"] = db.list_jobs(host_id, 50)
    ctx["containers"] = db.query("SELECT * FROM containers WHERE host_id = ? ORDER BY compose_project, name",
                                 (host_id,))
    if tab == "packages":
        ctx["packages"] = db.query("SELECT name, arch, version FROM packages WHERE host_id = ? AND name LIKE ? "
                                   "ORDER BY name", (host_id, f"%{q}%"))
    if tab == "changes":
        ctx["events"] = db.query("SELECT * FROM package_events WHERE host_id = ? ORDER BY id DESC LIMIT 1000",
                                 (host_id,))
        ctx["inv_events"] = db.query("SELECT * FROM inventory_events WHERE host_id = ? ORDER BY id DESC LIMIT 1000",
                                     (host_id,))
    from .web_inventory import host_inventory_context  # spät importieren (zirkulärer Import)
    ctx.update(host_inventory_context(db, host, tab))
    if tab == "history":
        ctx["history"] = db.query("SELECT * FROM report_history WHERE host_id = ? ORDER BY ts DESC LIMIT 500",
                                  (host_id,))
    return render(request, "host.html", **ctx)


@router.post("/hosts/{host_id}/jobs")
def host_create_job(host_id: str, type: str = Form(...), packages: str = Form(""), security_only: str = Form(""),
                    delay_minutes: int = Form(1), container: str = Form(""), project: str = Form(""),
                    back: str = Form("jobs"), user: str = Depends(web_role("operator")),
                    db: Database = Depends(get_db)):
    _host(db, host_id)
    tab = back if back in ("jobs", "containers", "drift", "updates", "overview") else "jobs"
    try:
        params = validate_job(type, {"packages": packages, "security_only": bool(security_only),
                                     "delay_minutes": delay_minutes, "container": container,
                                     "project": project or container})
    except ValueError as e:
        return redirect(f"/hosts/{host_id}?tab={tab}", err=str(e))
    job_id = db.create_job(host_id, type, params, created_by=user)
    db.audit(user, "job.create", f"#{job_id} {type} auf {host_id}")
    return redirect(f"/hosts/{host_id}?tab={tab}", msg=f"Job angelegt: {JOB_TYPES[type]}")


@router.post("/hosts/{host_id}/meta")
def host_meta(host_id: str, profile: str = Form(""), tags: str = Form(""), user: str = Depends(web_role("operator")),
              db: Database = Depends(get_db)):
    _host(db, host_id)
    if profile and not db.get_profile(profile):
        return redirect(f"/hosts/{host_id}", err="Profil existiert nicht")
    db.update_host_meta(host_id, profile=profile, tags=tags.strip())
    return redirect(f"/hosts/{host_id}", msg="Gespeichert")


@router.post("/hosts/{host_id}/delete")
def host_delete(host_id: str, user: str = Depends(web_role("admin")), db: Database = Depends(get_db)):
    host = _host(db, host_id)
    db.delete_host(host_id)
    db.audit(user, "host.delete", host["hostname"])
    return redirect("/", msg=f"Host {host['hostname']} gelöscht")


# --------------------------------------------------------------------------
# Pakete, Kernel, Drift
# --------------------------------------------------------------------------

@router.get("/packages", response_class=HTMLResponse)
def packages(request: Request, q: str = "", only_updates: str = "", user: str = Depends(require_web_user),
             db: Database = Depends(get_db)):
    if only_updates:
        rows = db.query(
            "SELECT name, COUNT(DISTINCT host_id) AS hosts, COUNT(DISTINCT new_version) AS versions, "
            "MAX(security) AS security FROM updates WHERE name LIKE ? GROUP BY name "
            "ORDER BY security DESC, hosts DESC, name LIMIT 1000", (f"%{q}%",))
    else:
        rows = db.query(
            "SELECT p.name, COUNT(DISTINCT p.host_id) AS hosts, COUNT(DISTINCT p.version) AS versions, "
            "(SELECT COUNT(DISTINCT u.host_id) FROM updates u WHERE u.name = p.name) AS outdated, "
            "(SELECT MAX(u.security) FROM updates u WHERE u.name = p.name) AS security "
            "FROM packages p WHERE p.name LIKE ? GROUP BY p.name ORDER BY p.name LIMIT 1000", (f"%{q}%",))
    return render(request, "packages.html", rows=rows, q=q, only_updates=only_updates)


@router.get("/packages/{name}", response_class=HTMLResponse)
def package_detail(request: Request, name: str, user: str = Depends(require_web_user),
                   db: Database = Depends(get_db)):
    rows = db.query(
        "SELECT h.id AS host_id, h.hostname, h.os_pretty, h.os_id, h.os_version, p.version, p.arch, "
        "u.new_version, u.security FROM packages p JOIN hosts h ON h.id = p.host_id "
        "LEFT JOIN updates u ON u.host_id = p.host_id AND u.name = p.name AND u.arch = p.arch "
        "WHERE p.name = ? ORDER BY h.os_id, h.os_version, p.version, h.hostname", (name,))
    by_version: dict[str, list] = defaultdict(list)
    for r in rows:
        by_version[r["version"]].append(r)
    missing = db.query("SELECT id, hostname FROM hosts WHERE id NOT IN (SELECT host_id FROM packages WHERE name = ?) "
                       "ORDER BY hostname", (name,))
    return render(request, "package.html", name=name, rows=rows, by_version=by_version, missing=missing)


@router.get("/containers", response_class=HTMLResponse)
def containers_view(request: Request, q: str = "", filter: str = "", user: str = Depends(require_web_user),
                    db: Database = Depends(get_db)):
    sql = "SELECT c.*, h.hostname FROM containers c JOIN hosts h ON h.id = c.host_id WHERE (c.name LIKE ? OR c.image LIKE ?) "
    if filter == "problems":
        sql += "AND c.problem != '' "
    elif filter == "updates":
        sql += "AND (c.update_available = 1 OR c.recreate_needed = 1) "
    elif filter == "stopped":
        sql += "AND c.state != 'running' "
    rows = db.query(sql + "ORDER BY h.hostname, c.compose_project, c.name", (f"%{q}%", f"%{q}%"))
    # Images: welche Version (Digest) läuft wo?
    images: dict[str, dict[str, list]] = defaultdict(lambda: defaultdict(list))
    for r in db.query("SELECT c.image, c.image_digest, c.name, c.host_id, h.hostname FROM containers c "
                      "JOIN hosts h ON h.id = c.host_id ORDER BY c.image"):
        images[r["image"] or "?"][r["image_digest"] or "lokal gebaut"].append(r)
    return render(request, "containers.html", rows=rows, q=q, filter=filter,
                  images=sorted(images.items()))


@router.get("/kernels", response_class=HTMLResponse)
def kernels(request: Request, user: str = Depends(require_web_user), db: Database = Depends(get_db)):
    hosts = db.list_hosts()
    by_kernel: dict[str, list] = defaultdict(list)
    for h in hosts:
        by_kernel[h["kernel"] or "unbekannt"].append(h)
    pending = db.query(
        "SELECT h.id, h.hostname, h.kernel, u.name, u.new_version FROM updates u JOIN hosts h ON h.id = u.host_id "
        "WHERE u.name LIKE 'linux-image-%' OR u.name IN ('kernel', 'kernel-core') ORDER BY h.hostname")
    return render(request, "kernels.html", by_kernel=sorted(by_kernel.items(), key=lambda kv: -len(kv[1])),
                  pending=pending, reboot_hosts=[h for h in hosts if h["reboot_required"]])


@router.get("/drift", response_class=HTMLResponse)
def drift_view(request: Request, os: str = "", user: str = Depends(require_web_user), db: Database = Depends(get_db),
               settings=Depends(get_settings)):
    now = int(time.time())
    hosts = db.list_hosts()
    host_issues = []
    for h in hosts:
        issues = [i for i in drift.host_issues(db, h, settings.offline_after, now)
                  if i["kind"] not in ("security", "reboot")]
        if issues:
            host_issues.append((h, issues))
    os_list = sorted({f"{h['os_id']} {h['os_version']}" for h in hosts if h["os_id"]})
    spread = drift.fleet_version_spread(db, only_os=os or None)
    from .web_inventory import fleet_service_deviations
    return render(request, "drift.html", host_issues=host_issues, spread=spread[:500], spread_total=len(spread),
                  os_list=os_list, os=os, service_dev=fleet_service_deviations(db))


# --------------------------------------------------------------------------
# Jobs
# --------------------------------------------------------------------------

@router.get("/jobs", response_class=HTMLResponse)
def jobs(request: Request, user: str = Depends(require_web_user), db: Database = Depends(get_db)):
    return render(request, "jobs.html", jobs=db.list_jobs(limit=300))


@router.get("/jobs/{job_id}", response_class=HTMLResponse)
def job_detail(request: Request, job_id: int, user: str = Depends(require_web_user), db: Database = Depends(get_db)):
    job = db.get_job(job_id)
    if not job:
        raise HTTPException(status_code=404, detail="Job nicht gefunden")
    return render(request, "job.html", job=job)


@router.post("/jobs/{job_id}/cancel")
def job_cancel(job_id: int, user: str = Depends(web_role("operator")), db: Database = Depends(get_db)):
    if db.cancel_job(job_id):
        return redirect(f"/jobs/{job_id}", msg="Job abgebrochen")
    return redirect(f"/jobs/{job_id}", err="Job läuft bereits oder ist abgeschlossen")


# --------------------------------------------------------------------------
# Profile
# --------------------------------------------------------------------------

def _lines(text: str) -> list[str]:
    return [line.strip() for line in (text or "").splitlines() if line.strip()]


@router.get("/profiles", response_class=HTMLResponse)
def profiles(request: Request, user: str = Depends(require_web_user), db: Database = Depends(get_db)):
    counts = Counter(h["profile"] for h in db.list_hosts())
    return render(request, "profiles.html", profiles=db.list_profiles(), counts=counts)


@router.get("/profiles/{name}", response_class=HTMLResponse)
def profile_edit(request: Request, name: str, user: str = Depends(require_web_user), db: Database = Depends(get_db)):
    if name == "_new":
        profile = {"name": "", "description": "", "os_id": "ubuntu", "os_version": "24.04", "kernel_pattern": "",
                   "required_packages": "", "forbidden_packages": "",
                   "install": {"locale": "de_DE.UTF-8", "keyboard": "de", "timezone": "Europe/Berlin",
                               "username": "admin", "storage_layout": "lvm", "hostname_prefix": "srv",
                               "extra_packages": [], "ssh_keys": [], "late_commands": []}}
        is_new = True
    else:
        profile = db.get_profile(name)
        if not profile:
            raise HTTPException(status_code=404, detail="Profil nicht gefunden")
        is_new = False
    return render(request, "profile.html", profile=profile, is_new=is_new,
                  installer=installers.installer(profile), family=installers.family(profile),
                  enroll_token=_visible_token(request, db.get_setting("enroll_token")), base=base_url(request))


@router.post("/profiles/{name}")
def profile_save(request: Request, name: str, new_name: str = Form(""), description: str = Form(""),
                 os_id: str = Form("ubuntu"), os_version: str = Form(""), kernel_pattern: str = Form(""),
                 required_packages: str = Form(""), forbidden_packages: str = Form(""),
                 required_containers: str = Form(""), required_users: str = Form(""),
                 forbidden_users: str = Form(""), allowed_admins: str = Form(""), required_services: str = Form(""),
                 forbidden_services: str = Form(""), expected_dns: str = Form(""), firewall_required: str = Form(""),
                 allowed_ports: str = Form(""), locale: str = Form(""),
                 keyboard: str = Form(""), timezone: str = Form(""), username: str = Form(""),
                 password: str = Form(""), ssh_keys: str = Form(""), storage_layout: str = Form("lvm"),
                 hostname_prefix: str = Form(""), extra_packages: str = Form(""), iso_url: str = Form(""),
                 netboot_path: str = Form(""), kernel_params: str = Form(""), late_commands: str = Form(""),
                 vm_packages: str = Form(""), updates: str = Form("security"), mirror: str = Form(""),
                 disk: str = Form(""),
                 user: str = Depends(web_role("admin")), db: Database = Depends(get_db)):
    target = (new_name or name).strip()
    if name == "_new" or not db.get_profile(name):
        if not PROFILE_NAME_RE.match(target) or target == "_new":
            return redirect("/profiles/_new", err="Ungültiger Profilname (a-z, 0-9, . _ -)")
        if db.get_profile(target):
            return redirect("/profiles/_new", err="Profil existiert bereits")
        existing_install: dict = {}
    else:
        target = name
        existing_install = db.get_profile(name)["install"]

    password_hash = existing_install.get("password_hash", "")
    if password.strip():
        password_hash = password.strip() if is_crypt_hash(password.strip()) else sha512_crypt(password)
    install = {
        **existing_install,
        "locale": locale.strip(), "keyboard": keyboard.strip(), "timezone": timezone.strip(),
        "username": username.strip() or "admin", "password_hash": password_hash,
        "ssh_keys": _lines(ssh_keys), "storage_layout": storage_layout,
        "hostname_prefix": hostname_prefix.strip(), "extra_packages": _lines(extra_packages.replace(",", "\n")),
        "iso_url": iso_url.strip(), "netboot_path": netboot_path.strip(), "kernel_params": kernel_params.strip(),
        "late_commands": _lines(late_commands), "vm_packages": _lines(vm_packages.replace(",", "\n")),
        "updates": updates if updates in ("security", "all") else "security",
        "mirror": mirror.strip(), "disk": disk.strip(),
    }
    db.save_profile({"name": target, "description": description.strip(), "os_id": os_id.strip(),
                     "os_version": os_version.strip(), "kernel_pattern": kernel_pattern.strip(),
                     "required_packages": required_packages, "forbidden_packages": forbidden_packages,
                     "required_containers": required_containers, "required_users": required_users,
                     "forbidden_users": forbidden_users, "allowed_admins": allowed_admins,
                     "required_services": required_services, "forbidden_services": forbidden_services,
                     "expected_dns": expected_dns, "firewall_required": "1" if firewall_required else "",
                     "allowed_ports": allowed_ports, "install": install})
    db.audit(user, "profile.save", target)
    return redirect(f"/profiles/{target}", msg="Profil gespeichert")


@router.post("/profiles/{name}/clear-password")
def profile_clear_password(name: str, user: str = Depends(web_role("admin")), db: Database = Depends(get_db)):
    profile = db.get_profile(name)
    if not profile:
        raise HTTPException(status_code=404)
    profile["install"]["password_hash"] = ""
    db.save_profile(profile)
    return redirect(f"/profiles/{name}", msg="Passwort entfernt (Login nur noch per SSH-Key)")


@router.post("/profiles/{name}/delete")
def profile_delete(name: str, user: str = Depends(web_role("admin")), db: Database = Depends(get_db)):
    db.delete_profile(name)
    db.audit(user, "profile.delete", name)
    return redirect("/profiles", msg=f"Profil {name} gelöscht")


# --------------------------------------------------------------------------
# Provisionierung
# --------------------------------------------------------------------------

@router.get("/provisioning", response_class=HTMLResponse)
def provisioning_view(request: Request, user: str = Depends(web_role("operator")), db: Database = Depends(get_db),
                      settings=Depends(get_settings)):
    boot_dir = Path(settings.boot_dir)
    boot_trees = sorted(p.name for p in boot_dir.iterdir() if p.is_dir()) if boot_dir.is_dir() else []
    return render(request, "provisioning.html",
                  enroll_token=_visible_token(request, db.get_setting("enroll_token")),
                  api_token=_visible_token(request, request.app.state.api_token), base=base_url(request), profiles=db.list_profiles(),
                  machines=db.list_machines(), default_profile=default_profile_name(db),
                  pxe_unknown_action=db.get_setting("pxe_unknown_action") or "menu", boot_trees=boot_trees,
                  public_url_set=bool(settings.public_url))


@router.post("/provisioning/settings")
def provisioning_settings(default_profile: str = Form(""), pxe_unknown_action: str = Form("menu"),
                          user: str = Depends(web_role("admin")), db: Database = Depends(get_db)):
    if default_profile and db.get_profile(default_profile):
        db.set_setting("default_profile", default_profile)
    db.set_setting("pxe_unknown_action", "install" if pxe_unknown_action == "install" else "menu")
    return redirect("/provisioning", msg="Einstellungen gespeichert")


@router.post("/provisioning/machines")
def machine_save(mac: str = Form(...), hostname: str = Form(...), profile: str = Form(""), notes: str = Form(""),
                 user: str = Depends(web_role("operator")), db: Database = Depends(get_db)):
    if not normalize_mac(mac):
        return redirect("/provisioning", err="Ungültige MAC-Adresse")
    hostname = hostname.strip().lower()
    if not HOSTNAME_RE.match(hostname):
        return redirect("/provisioning", err="Ungültiger Hostname (a-z, 0-9, -)")
    db.save_machine(mac, hostname, profile or None, notes.strip())
    return redirect("/provisioning", msg=f"Maschine {hostname} gespeichert")


@router.post("/provisioning/machines/{mac}/reinstall")
def machine_reinstall(mac: str, enable: str = Form("1"), user: str = Depends(web_role("operator")),
                      db: Database = Depends(get_db)):
    db.set_machine_reinstall(mac, enable == "1")
    return redirect("/provisioning", msg="Neuinstallation vorgemerkt" if enable == "1" else "Neuinstallation aufgehoben")


@router.post("/provisioning/machines/{mac}/delete")
def machine_delete(mac: str, user: str = Depends(web_role("operator")), db: Database = Depends(get_db)):
    db.delete_machine(mac)
    return redirect("/provisioning", msg="Maschine entfernt")


# --------------------------------------------------------------------------
# Benutzer
# --------------------------------------------------------------------------

USERNAME_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{1,31}$")
MIN_PASSWORD = 10


def _check_password(password: str) -> str | None:
    if len(password) < MIN_PASSWORD:
        return f"Passwort muss mindestens {MIN_PASSWORD} Zeichen lang sein"
    return None


@router.get("/users", response_class=HTMLResponse)
def users(request: Request, user: str = Depends(web_role("admin")), db: Database = Depends(get_db)):
    return render(request, "users.html", users=db.list_users(), audit=db.list_audit(300))


@router.post("/users")
def user_create(username: str = Form(...), password: str = Form(...), role: str = Form("viewer"),
                email: str = Form(""), user: str = Depends(web_role("admin")), db: Database = Depends(get_db)):
    username = username.strip().lower()
    if not USERNAME_RE.match(username):
        return redirect("/users", err="Ungültiger Benutzername (a-z, 0-9, . _ -, 2–32 Zeichen)")
    if db.get_user(username):
        return redirect("/users", err="Benutzer existiert bereits")
    if role not in ROLES:
        return redirect("/users", err="Unbekannte Rolle")
    problem = _check_password(password)
    if problem:
        return redirect("/users", err=problem)
    db.create_user(username, hash_password(password), role, email.strip())
    db.audit(user, "user.create", f"{username} ({role})")
    return redirect("/users", msg=f"Benutzer {username} angelegt")


def _guard_last_admin(db: Database, target: str, new_role: str | None = None, disabling: bool = False) -> str | None:
    row = db.get_user(target)
    if row and row["role"] == "admin" and not row["disabled"] and db.active_admin_count() <= 1:
        if disabling or (new_role is not None and new_role != "admin"):
            return "Der letzte aktive Admin kann nicht herabgestuft, deaktiviert oder gelöscht werden"
    return None


@router.post("/users/{username}")
def user_update(username: str, role: str = Form(...), email: str = Form(""), disabled: str = Form(""),
                password: str = Form(""), user: str = Depends(web_role("admin")), db: Database = Depends(get_db)):
    if not db.get_user(username):
        raise HTTPException(status_code=404, detail="Benutzer nicht gefunden")
    if role not in ROLES:
        return redirect("/users", err="Unbekannte Rolle")
    problem = _guard_last_admin(db, username, new_role=role, disabling=bool(disabled))
    if problem:
        return redirect("/users", err=problem)
    if password:
        problem = _check_password(password)
        if problem:
            return redirect("/users", err=problem)
    db.update_user(username, role=role, email=email.strip(), disabled=bool(disabled),
                   password_hash=hash_password(password) if password else None)
    db.audit(user, "user.update", f"{username}: Rolle {role}{', deaktiviert' if disabled else ''}"
                                  f"{', Passwort gesetzt' if password else ''}")
    return redirect("/users", msg=f"Benutzer {username} gespeichert")


@router.post("/users/{username}/delete")
def user_delete(username: str, user: str = Depends(web_role("admin")), db: Database = Depends(get_db)):
    if username == user:
        return redirect("/users", err="Du kannst dich nicht selbst löschen")
    problem = _guard_last_admin(db, username, disabling=True)
    if problem:
        return redirect("/users", err=problem)
    db.delete_user(username)
    db.audit(user, "user.delete", username)
    return redirect("/users", msg=f"Benutzer {username} gelöscht")


@router.get("/account", response_class=HTMLResponse)
def account(request: Request, user: str = Depends(require_web_user)):
    return render(request, "account.html")


@router.post("/account")
def account_update(request: Request, current_password: str = Form(...), new_password: str = Form(""),
                   email: str = Form(""), user: str = Depends(require_web_user), db: Database = Depends(get_db),
                   settings=Depends(get_settings)):
    row = db.get_user(user)
    if not verify_password(current_password, row["password_hash"]):
        return redirect("/account", err="Aktuelles Passwort ist falsch")
    db.update_user(user, email=email.strip())
    if not new_password:
        return redirect("/account", msg="Gespeichert")
    problem = _check_password(new_password)
    if problem:
        return redirect("/account", err=problem)
    db.update_user(user, password_hash=hash_password(new_password))
    db.audit(user, "user.password", "eigenes Passwort geändert")
    # Neue Session ausstellen (alte sind durch session_gen ungültig)
    row = db.get_user(user)
    resp = redirect("/account", msg="Passwort geändert")
    resp.set_cookie(SESSION_COOKIE, sign_session(f"{user}:{row['session_gen']}", request.app.state.session_secret),
                    httponly=True, samesite="strict", secure=settings.secure_cookies, max_age=12 * 3600)
    return resp


# --------------------------------------------------------------------------
# Benachrichtigungen
# --------------------------------------------------------------------------

@router.get("/settings", response_class=HTMLResponse)
def notify_settings(request: Request, user: str = Depends(web_role("admin")), db: Database = Depends(get_db)):
    cfg = notify.load_config(db)
    return render(request, "settings.html", cfg=cfg, events=notify.EVENTS,
                  log=db.query("SELECT * FROM notifications ORDER BY id DESC LIMIT 100"))


@router.post("/settings")
async def notify_settings_save(request: Request, user: str = Depends(web_role("admin")),
                               db: Database = Depends(get_db)):
    form = await request.form()
    cfg = notify.load_config(db)
    email = cfg["email"]
    email["enabled"] = form.get("email_enabled") == "1"
    email["host"] = str(form.get("smtp_host", "")).strip()
    try:
        email["port"] = int(form.get("smtp_port") or 587)
    except ValueError:
        return redirect("/settings", err="Ungültiger SMTP-Port")
    email["security"] = form.get("smtp_security") if form.get("smtp_security") in ("starttls", "ssl", "none") \
        else "starttls"
    email["username"] = str(form.get("smtp_username", "")).strip()
    if form.get("smtp_password"):
        email["password"] = str(form.get("smtp_password"))
    if form.get("smtp_password_clear") == "1":
        email["password"] = ""
    email["sender"] = str(form.get("smtp_sender", "")).strip()
    email["recipients"] = [r.strip() for r in str(form.get("recipients", "")).replace(",", "\n").splitlines()
                           if r.strip()]
    email["to_admins"] = form.get("to_admins") == "1"
    slack = cfg["slack"]
    slack["enabled"] = form.get("slack_enabled") == "1"
    webhook = str(form.get("slack_webhook", "")).strip()
    if webhook:
        if not webhook.startswith("https://"):
            return redirect("/settings", err="Slack-Webhook muss mit https:// beginnen")
        slack["webhook_url"] = webhook
    cfg["events"] = {k: form.get(f"event_{k}") == "1" for k in notify.EVENTS}
    cfg["public_url"] = base_url(request)
    notify.save_config(db, cfg)
    db.audit(user, "settings.notify", f"E-Mail {'an' if email['enabled'] else 'aus'}, "
                                      f"Slack {'an' if slack['enabled'] else 'aus'}")
    return redirect("/settings", msg="Gespeichert")


@router.post("/settings/test/{channel}")
def notify_test(request: Request, channel: str, user: str = Depends(web_role("admin"))):
    try:
        request.app.state.notifier.send_test(channel)
    except Exception as e:  # noqa: BLE001 - Fehler dem Admin anzeigen
        return redirect("/settings", err=f"Test fehlgeschlagen: {e}")
    return redirect("/settings", msg=f"Testnachricht über {channel} verschickt")
