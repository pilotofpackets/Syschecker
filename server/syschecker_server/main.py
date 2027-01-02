"""App-Factory und Einstiegspunkt."""

from __future__ import annotations

import logging
import os
import sqlite3
from contextlib import asynccontextmanager
from pathlib import Path
from urllib.parse import urlsplit

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles

from . import (__version__, api, assets, recovery, staging, standby, i18n, userexpiry, usertz, api_admin, api_app, api_git, gitprojects, gitsets, api_hosts, api_manage, api_proxmox, api_reports, api_schedules, api_vms, backup, categories, cleanup, clients, discovery, eol, provisioning, restore, restoretest, rollouts, safety, updateguard, vmbackup, vmwatch,
               vmmove, vmpolicy, pvemon, storagebox, trends, oncall, api_oncall, web_setup,
               tlsctx, vms, vulns, web, web_admin, web_auth, web_cron, web_groups, web_health, web_inventory, web_plans,
               web_access, web_baseline, web_changes, web_files, web_forward, web_proxmox, web_reports, web_rollouts,
               appupdates, macos, roles, web_about, web_app, web_git, web_apps, web_inventory_list, web_seclog, web_clients, web_discovery, web_ipam, web_pkg, web_pvemon, web_schedules, web_server, web_teams, web_vmpolicy, web_windows,
               web_vulns, web_oncall)
from .config import Settings
from .db import Database
from .deps import LoginRequired, MfaSetupRequired
from .notify import Notifier
from .pinger import Pinger
from .scheduling import Scheduler
from .security import hash_password, new_token

log = logging.getLogger("syschecker")

# Beispielwerte aus deploy/.env.example und den Anleitungen – öffentlich bekannt, also nie als Passwort übernehmen
EXAMPLE_PASSWORDS = ("bitte-aendern", "ein-langes-passwort", "a-long-password")

DEFAULT_PROFILE = {
    "name": "ubuntu-24.04",
    "description": "Ubuntu 24.04 LTS Server – Standardprofil",
    "os_id": "ubuntu",
    "os_version": "24.04",
    "kernel_pattern": "",
    "required_packages": "openssh-server\ncurl\nchrony\nunattended-upgrades\n",
    "forbidden_packages": "telnetd\nrsh-server\n",
    "install": {
        "locale": "de_DE.UTF-8",
        "keyboard": "de",
        "timezone": "Europe/Berlin",
        "username": "admin",
        "password_hash": "",
        "ssh_keys": [],
        "storage_layout": "lvm",
        "hostname_prefix": "ubuntu",
        "extra_packages": ["curl", "chrony", "unattended-upgrades"],
        # leer = ISO wird vom syschecker-Server unter /boot/<netboot_path>/live-server.iso geladen
        "iso_url": "",
        "netboot_path": "ubuntu-24.04",
        "late_commands": [],
    },
}


def bootstrap(db: Database, settings: Settings) -> None:
    """Initialisiert Secrets und Standarddaten beim ersten Start."""
    if settings.enroll_token:
        # per Umgebungsvariable festgelegt -> maßgeblich, Rotation dann über die Variable
        db.set_setting("enroll_token", settings.enroll_token)
        db.set_setting("enroll_token_from_env", "1")
    else:
        db.set_setting("enroll_token_from_env", "")
    if not db.get_setting("enroll_token"):
        db.set_setting("enroll_token", new_token(24))

    if settings.api_token:
        db.set_setting("api_token", settings.api_token)
    elif not db.get_setting("api_token"):
        db.set_setting("api_token", new_token(32))

    if not db.get_setting("session_secret"):
        db.set_setting("session_secret", new_token(32))

    db.recount_all_updates()          # Zählregel für offene/zurückgestellte Updates auf alle Hosts anwenden

    if not db.list_users():
        # Erster Start (oder Upgrade von einer Version ohne Benutzerverwaltung): ersten Admin anlegen.
        legacy = db.get_setting("admin_password_hash")
        if settings.admin_password and settings.admin_password not in EXAMPLE_PASSWORDS:
            pw_hash = hash_password(settings.admin_password)
        elif legacy:
            pw_hash = legacy
        else:
            password = new_token(12)
            pw_hash = hash_password(password)
            log.warning("=" * 60)
            log.warning("Kein (eigenes) SYSCHECKER_ADMIN_PASSWORD gesetzt. Generiertes Passwort für '%s': %s",
                        settings.admin_user, password)
            log.warning("=" * 60)
        db.create_user(settings.admin_user, pw_hash, "admin")
        db.audit(None, "user.bootstrap", settings.admin_user)

    if not db.list_profiles():
        db.save_profile(DEFAULT_PROFILE)
    categories.seed_defaults(db)


CSP = ("default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; "
       "img-src 'self' data: blob:; font-src 'self' data:; connect-src 'self'; object-src 'none'; "
       "base-uri 'self'; form-action 'self'; frame-ancestors 'self'")


def create_app(settings: Settings | None = None) -> FastAPI:
    settings = settings or Settings()
    tlsctx.configure(settings.ca_file)
    db = Database(settings.database)
    bootstrap(db, settings)
    try:
        from .web_plans import release_plan_jobs, repair_converted_plans
        repair_converted_plans(db)        # Baupläne, die „Bearbeiten“ früher auf „bestehende Maschine“ umstellte
        release_plan_jobs(db)             # Einrichtungs-Jobs neuer Maschinen nicht ans Wartungsfenster binden
    except Exception:  # noqa: BLE001 – Reparatur darf den Start nie verhindern
        logging.getLogger("syschecker").exception("Reparatur der Baupläne")
    # Server-Adresse aus der Weboberfläche (Server-Umzug) hat Vorrang vor SYSCHECKER_PUBLIC_URL
    settings.public_url_env = settings.public_url
    if db.get_setting("public_url"):
        settings.public_url = db.get_setting("public_url")

    from . import forward
    db.audit_hooks = [forward.audit_hook(db)]
    forwarder = forward.Forwarder(db)
    notifier = Notifier(db, settings.offline_after)
    safety.notifier = notifier
    rollouts.notifier = notifier
    updateguard.notifier = notifier
    updateguard.server_url = settings.public_url
    backup.notifier = notifier
    vmbackup.notifier = notifier
    vmpolicy.notifier = notifier
    vmmove.notifier = notifier
    restoretest.notifier = notifier
    vmwatch.notifier = notifier
    restore.notifier = notifier
    clients.notifier = notifier
    discovery.notifier = notifier
    pvemon.notifier = notifier
    pinger = Pinger(db, settings.ping_interval)
    pinger.notifier = notifier
    scheduler = Scheduler(db, settings, notifier=notifier)
    scheduler.tasks.append(backup.scheduled_task(db, settings))
    scheduler.tasks.append(vulns.scheduled_task(db, settings, notifier))
    scheduler.tasks.append(vms.scheduled_task(db))
    scheduler.tasks.append(cleanup.scheduled_task(db))
    scheduler.tasks.append(userexpiry.scheduled_task(db))
    scheduler.tasks.append(rollouts.scheduled_task(db))
    scheduler.tasks.append(updateguard.scheduled_task(db))
    scheduler.tasks.append(eol.scheduled_task(db))
    scheduler.tasks.append(appupdates.scheduled_task(db))
    scheduler.tasks.append(vmbackup.scheduled_task(db))
    scheduler.tasks.append(vmpolicy.scheduled_task(db))
    scheduler.tasks.append(storagebox.scheduled_task(db, notifier))
    scheduler.tasks.append(recovery.scheduled_task(db))     # Reste abgebrochener Aufgaben aufräumen
    scheduler.tasks.append(staging.scheduled_task(db))      # Zwischenablagen externer Sicherungsziele leeren
    scheduler.tasks.append(pvemon.scheduled_task(db))
    scheduler.tasks.append(clients.scheduled_task(db))
    scheduler.tasks.append(discovery.scheduled_task(db))
    from . import ipam
    scheduler.tasks.append(ipam.scheduled_task(db))
    scheduler.tasks.append(gitprojects.scheduled_task(db))
    scheduler.tasks.append(gitsets.scheduled_task(db, notifier))
    scheduler.tasks.append(trends.scheduled_task(db))
    scheduler.tasks.append(oncall.scheduled_task(db, notifier))
    from . import mobile
    mobile.notifier = notifier
    scheduler.tasks.append(mobile.scheduled_task(db))
    scheduler.tasks.append(safety.retry_task(db))
    from . import cis
    cis.notifier = notifier
    scheduler.tasks.append(cis.scheduled_task(db))

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        coordinator = None
        if db.pg and settings.background_tasks:
            # Standby-Betrieb: nur ein Server führt die Hintergrund-Dienste aus (standby.py)
            coordinator = standby.Coordinator(db, settings.role, roles.background(settings.role))
            coordinator.start()
        if settings.background_tasks and roles.background(settings.role):
            log.info("Rolle %s: Hintergrundaufgaben gestartet", settings.role)
            notifier.start(interval=min(30, max(5, settings.heartbeat_interval)))
            pinger.start()
            scheduler.start()
            forwarder.start()
        yield
        forwarder.stop()
        notifier.stop()
        pinger.stop()
        scheduler.stop()
        if coordinator:
            coordinator.stop()

    # API-Doku (Swagger UI) aus static/swagger – nichts vom CDN (FastAPI lädt sie sonst von cdn.jsdelivr.net)
    app = FastAPI(title="syschecker", version=__version__, docs_url=None, redoc_url=None, lifespan=lifespan)

    @app.get("/api/docs", include_in_schema=False)
    def api_docs():
        from fastapi.openapi.docs import get_swagger_ui_html
        return get_swagger_ui_html(openapi_url=app.openapi_url, title="syschecker – API",
                                   swagger_js_url="/static/swagger/swagger-ui-bundle.js",
                                   swagger_css_url="/static/swagger/swagger-ui.css",
                                   swagger_favicon_url="/static/swagger/favicon-32x32.png")
    app.state.db = db
    from .scheduling import timezone as _server_tz
    usertz.set_server_zone(_server_tz(db))          # Zeiten außerhalb einer Anfrage (Protokolle, Meldungen)
    app.state.notifier = notifier
    app.state.pinger = pinger
    app.state.scheduler = scheduler
    app.state.settings = settings
    app.state.session_secret = db.get_setting("session_secret")
    app.state.api_token = db.get_setting("api_token")
    _openapi_de, _openapi_cache = app.openapi, {}

    def openapi():
        """API-Beschreibung (/openapi.json, /api/docs) in der Sprache der Anfrage."""
        lang = i18n.current()
        if lang == i18n.DEFAULT:
            return _openapi_de()
        if lang not in _openapi_cache:
            _openapi_cache[lang] = i18n.translate_openapi(_openapi_de(), lang)
        return _openapi_cache[lang]

    app.openapi = openapi

    @app.get("/healthz", include_in_schema=False)
    def healthz():
        """Lebenszeichen für Docker/Monitoring (ohne Anmeldung, auch über HTTP, verrät nichts)."""
        db.one("SELECT 1 AS ok")
        return {"ok": True}

    @app.middleware("http")
    async def https_only(request: Request, call_next):
        path = request.url.path
        if settings.require_https and request.url.scheme != "https":
            provisioning = path.startswith(("/boot/", "/provision/")) and bool(settings.provisioning_url)
            if not provisioning and path not in ("/ca.crt", "/healthz"):
                if request.method in ("GET", "HEAD") and settings.public_url.startswith("https://") \
                        and not path.startswith("/api/"):
                    query = f"?{request.url.query}" if request.url.query else ""
                    return RedirectResponse(settings.public_url + path + query, status_code=307)
                return JSONResponse({"detail": "HTTPS erforderlich"}, status_code=403)
        response = await call_next(request)
        if request.url.scheme == "https":
            response.headers["Strict-Transport-Security"] = "max-age=31536000"
        if response.headers.get("content-type", "").startswith("text/html"):
            # alles nur vom eigenen Server – der Browser lädt nichts aus dem Internet (Schriften, Skripte, Bilder)
            response.headers.setdefault("Content-Security-Policy", CSP)
            response.headers.setdefault("Referrer-Policy", "same-origin")
        elif path.startswith("/api/"):
            response.headers.setdefault("Cache-Control", "no-store")     # Antworten können Geheimnisse enthalten
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        return response

    @app.middleware("http")
    async def origin_check(request: Request, call_next):
        # CSRF-Schutz für Formulare: schreibende Anfragen fremder Seiten ablehnen – auch ohne Cookie (sonst ließe
        # sich jemand unbemerkt mit einem fremden Konto anmelden). "null" schicken abgeschottete Rahmen (sandbox);
        # auf einem Nachbar-Namen derselben Domain hält SameSite=Strict sie nicht auf. Agents, App und Skripte
        # schicken kein Origin; Anfragen mit Token kann eine fremde Seite nicht auslösen.
        if request.method not in ("GET", "HEAD", "OPTIONS"):
            origin = request.headers.get("origin")
            if origin and not (request.headers.get("authorization") and not request.cookies) \
                    and urlsplit(origin).netloc != request.headers.get("host"):
                return JSONResponse({"detail": "Cross-Origin-Anfrage abgelehnt"}, status_code=403)
        return await call_next(request)

    if settings.role != "all":
        @app.middleware("http")
        async def role_filter(request: Request, call_next):
            # zuletzt registriert = läuft zuerst: fremde Pfade gar nicht erst bearbeiten
            if not roles.allowed(settings.role, request.url.path):
                return JSONResponse({"detail": "Nicht gefunden"}, status_code=404)
            return await call_next(request)

    # zuletzt registriert = außen: übersetzt auch die Antworten der Middlewares oben (Accept-Language: en)
    app.middleware("http")(i18n.middleware)
    app.add_middleware(assets.Compress)             # ganz außen: packt die fertige Antwort

    @app.exception_handler(MfaSetupRequired)
    async def mfa_setup_redirect(request: Request, exc: MfaSetupRequired):
        return RedirectResponse(url="/account?err=Bitte%20zuerst%20die%20Zwei-Faktor-Anmeldung%20einrichten",
                                status_code=303)

    @app.exception_handler(LoginRequired)
    async def login_redirect(request: Request, exc: LoginRequired):
        return RedirectResponse(url=f"/login?next={request.url.path}", status_code=303)

    app.include_router(api.router)
    app.include_router(api_app.router)
    app.include_router(api_git.router)
    app.include_router(api_vms.router)
    app.include_router(api_manage.router)
    app.include_router(api_admin.router)
    app.include_router(api_hosts.router)
    from . import api_cis, web_cis
    app.include_router(api_cis.router)
    app.include_router(web_cis.router)
    app.include_router(api_schedules.router)
    app.include_router(api_proxmox.router)
    app.include_router(api_reports.router)
    app.include_router(provisioning.router)
    app.include_router(web_app.router)              # vor web: /settings/notifications/app-push
    app.include_router(web_git.router)
    app.include_router(web.router)
    app.include_router(web_inventory.router)
    app.include_router(web_plans.router)
    app.include_router(web_schedules.router)
    app.include_router(web_admin.router)
    app.include_router(web_vulns.router)
    app.include_router(web_health.router)
    app.include_router(web_health.api)
    app.include_router(web_groups.router)
    app.include_router(web_rollouts.router)
    app.include_router(web_changes.router)
    app.include_router(web_access.router)
    app.include_router(web_server.router)
    app.include_router(web_windows.router)         # vor web_pkg: /package-catalog/windows/…
    app.include_router(web_windows.api)
    app.include_router(web_pkg.router)
    app.include_router(web_vmpolicy.router)
    app.include_router(web_pvemon.router)
    app.include_router(web_pvemon.api)
    app.include_router(web_clients.router)
    app.include_router(web_clients.api)
    app.include_router(web_discovery.router)
    app.include_router(web_discovery.api)
    app.include_router(web_ipam.router)
    app.include_router(web_ipam.api)
    app.include_router(macos.router)
    app.include_router(web_apps.router)
    app.include_router(web_inventory_list.router)
    app.include_router(web_seclog.router)
    app.include_router(web_seclog.api)
    app.include_router(web_inventory_list.api)
    app.include_router(web_apps.api)
    app.include_router(web_about.router)
    app.include_router(web_about.api)
    app.include_router(web_reports.router)
    app.include_router(web_auth.router)
    app.include_router(web_files.router)
    app.include_router(web_baseline.router)
    app.include_router(web_teams.router)
    app.include_router(web_forward.router)
    app.include_router(web_cron.router)
    app.include_router(web_proxmox.router)
    app.include_router(web_oncall.router)
    app.include_router(api_oncall.router)
    app.include_router(web_setup.router)
    app.include_router(web_setup.api_router)
    app.include_router(assets.router)              # vor dem Verzeichnis: /static/app-<sprache>.js
    app.mount("/static", assets.Static(directory=str(assets.STATIC)), name="static")

    boot_dir = Path(settings.boot_dir)
    boot_dir.mkdir(parents=True, exist_ok=True)
    app.mount("/boot", StaticFiles(directory=str(boot_dir)), name="boot")
    return app


def cli(argv: list[str]) -> int:
    """Verwaltungsbefehle: reset-password <benutzer> | create-admin <benutzer> |
    agent-keygen <schlüsseldatei> | sign-agent <schlüsseldatei> [agent-datei] | restore <backup> [--force] |
    sbom [--no-os] [--out datei] | backup-now | migrate-db [--from datei.db] [--to postgresql://…] [--force] |
    standby-status"""
    from . import signing
    if argv and argv[0] == "standby-status":
        from . import standby as _standby
        return _standby.cli_status()
    if argv and argv[0] == "migrate-db":
        from . import dbcopy
        return dbcopy.cli_migrate(argv[1:])
    if len(argv) in (2, 3) and argv[0] == "restore":
        try:
            print(backup.restore(argv[1], Settings(), force="--force" in argv[2:]))
        except (OSError, RuntimeError, sqlite3.Error) as e:
            print(f"Wiederherstellung fehlgeschlagen: {e}")
            return 1
        return 0
    if len(argv) == 3 and argv[0] == "decrypt-backup":
        phrase = os.environ.get("SYSCHECKER_BACKUP_PASSPHRASE") or __import__("getpass").getpass("Passphrase: ")
        try:
            backup.decrypt_file(argv[1], argv[2], phrase)
        except (OSError, RuntimeError) as e:
            print(f"Entschlüsseln fehlgeschlagen: {e}")
            return 1
        print(f"Entschlüsselt: {argv[2]}")
        return 0
    if argv and argv[0] == "sbom":
        from . import sbom
        return sbom.cli(argv[1:])
    if len(argv) == 2 and argv[0] == "agent-keygen":
        return signing.cli_keygen(argv[1])
    if len(argv) in (2, 3) and argv[0] == "sign-agent":
        agent = argv[2] if len(argv) == 3 else str(Path(Settings().agent_dir) / signing.AGENT_FILE)
        return signing.cli_sign(argv[1], agent)
    settings = Settings()
    db = Database(settings.database)
    if len(argv) == 2 and argv[0] in ("reset-password", "create-admin"):
        username = argv[1]
        password = new_token(12)
        if argv[0] == "reset-password":
            if not db.get_user(username):
                print(f"Benutzer {username} existiert nicht")
                return 1
            db.update_user(username, password_hash=hash_password(password), disabled=False)
            userexpiry.clear_past(db, username)
            db.unlock_user(username)
        else:
            if db.get_user(username):
                print(f"Benutzer {username} existiert bereits")
                return 1
            db.create_user(username, hash_password(password), "admin")
        db.audit("cli", f"user.{argv[0]}", username)
        print(f"Neues Passwort für {username}: {password}")
        return 0
    if argv == ["backup-now"]:
        try:
            result = backup.create_backup(db, settings, "manuell (Kommandozeile)", by="cli")
        except (OSError, RuntimeError, sqlite3.Error) as e:
            print(f"Backup fehlgeschlagen: {e}")
            return 1
        print(f"Backup erstellt: {result['name']} ({result['size']} Bytes)")
        return 0
    print("Verwendung: syschecker-server [reset-password <benutzer> | create-admin <benutzer> | "
          "agent-keygen <schlüsseldatei> | sign-agent <schlüsseldatei> [agent-datei] | backup-now | "
          "restore <backup.tar.gz[.enc]> [--force] | decrypt-backup <datei.enc> <ziel.tar.gz> | "
          "migrate-db [--from datei.db] [--to postgresql://…] [--force] | standby-status | sbom]")
    return 2


def trusted_proxies(env=None) -> str:
    """Adressen, deren X-Forwarded-For/-Proto gilt: der Reverse-Proxy (``SYSCHECKER_TRUSTED_PROXIES``, Docker: Caddy)
    und – mit mehreren syschecker-Servern – die Load Balancer davor (``SYSCHECKER_LB_NETS``, docs/standby.md).
    Ungültige Einträge werden mit Warnung ignoriert, damit ein Tippfehler nicht still alles freigibt."""
    import ipaddress
    import re

    env = os.environ if env is None else env
    out = []
    for name, default in (("SYSCHECKER_TRUSTED_PROXIES", "127.0.0.1"), ("SYSCHECKER_LB_NETS", "")):
        for item in re.split(r"[\s,]+", env.get(name, default) or ""):
            if not item:
                continue
            if item == "*":                       # ausdrücklich alle (nur hinter einer Firewall sinnvoll)
                out.append(item)
                continue
            try:
                ipaddress.ip_network(item, strict=False)
            except ValueError:
                log.warning("%s: %r ist keine IP-Adresse bzw. kein Netz – ignoriert", name, item)
                continue
            if item not in out:
                out.append(item)
    return ",".join(out) or "127.0.0.1"


def run() -> None:
    import sys

    import uvicorn

    if len(sys.argv) > 1:
        raise SystemExit(cli(sys.argv[1:]))
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    settings = Settings()
    tls = {"ssl_certfile": settings.tls_cert, "ssl_keyfile": settings.tls_key} \
        if settings.tls_cert and settings.tls_key else {}
    uvicorn.run(create_app(settings), host=os.environ.get("SYSCHECKER_HOST", "0.0.0.0"),
                port=int(os.environ.get("SYSCHECKER_PORT", "8000")), proxy_headers=True,
                forwarded_allow_ips=trusted_proxies(), **tls)


if __name__ == "__main__":
    run()
