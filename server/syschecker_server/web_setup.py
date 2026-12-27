"""Web und API: Einrichtung Schritt für Schritt (setupwizard.py) und das Hilfe-Center (helpcontent.py)."""

from __future__ import annotations

import os

from fastapi import APIRouter, Depends, Form, HTTPException, Request
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import HTMLResponse

from . import (adminops, backup, enrollment, helpcontent, i18n, manuals, mfa, notify, offsite, proxmox, scheduling,
               selfupdate, setupwizard, usertz, web_server)
from .db import Database
from .deps import api_role, current_user, get_db, web_role
from .provisioning import base_url
from .web import (CHANNEL_INFO, TOTP_WRONG, confirm_email, confirm_totp, redirect, render, save_channel,
                  send_mfa_mail)

router = APIRouter(include_in_schema=False)
api_router = APIRouter(prefix="/api/v1", tags=["admin"])


HOST_OS = ("linux", "windows", "mac", "node")
WINDOWS_CMD = ("Invoke-WebRequest '{base}/windows/install-agent.ps1' -OutFile $env:TEMP\\install-agent.ps1 -UseBasicParsing\n"
               "powershell.exe -ExecutionPolicy Bypass -File $env:TEMP\\install-agent.ps1 -Token '{token}'")


def _to(step: str, msg: str | None = None, err: str | None = None, extra: str = ""):
    return redirect(f"/setup?step={step}{extra}", msg=msg, err=err)


def _after(step: str) -> str:
    keys = setupwizard.WIZARD_KEYS
    return keys[min(keys.index(step) + 1, len(keys) - 1)]


def _head(step: str, items: list[dict]) -> dict:
    """Überschrift und Erklärung einer Seite – bei bekannten Schritten dieselben Texte wie in der Übersicht."""
    own = {"welcome": ("Willkommen bei syschecker", "In wenigen Minuten ist alles bereit. Zuerst Sprache und Zeit."),
           "more": ("Was danach noch lohnt", "Alles hier ist freiwillig und jederzeit unter Verwaltung zu finden."),
           "done": ("Übersicht", "syschecker erkennt selbst, was schon erledigt ist – abhaken musst du nichts.")}
    if step in own:
        return {"title": own[step][0], "text": own[step][1], "done": False}
    return next(s for s in items if s["key"] == step)


def _ctx_welcome(request: Request, db: Database, user: str) -> dict:
    lang = db.get_setting("language") or i18n.explicit(request.headers.get("accept-language")) or i18n.default_language(db)
    tz = db.get_setting("timezone") or str(usertz.browser_zone(request) or scheduling.timezone(db))
    return {"language": lang, "timezone": tz}


def _ctx_mfa(request: Request, db: Database, user: str) -> dict:
    me = dict(db.get_user(user))
    qr = mfa.qr_svg(mfa.otpauth_uri(me["totp_pending"], user)) if me["totp_pending"] and not me["mfa_method"] else ""
    others = [u["username"] for u in db.query("SELECT username FROM users WHERE role = 'admin' AND disabled = 0 AND "
                                              "COALESCE(mfa_method, '') = '' AND username != ?", (user,))]
    return {"me": me, "totp_qr": qr, "others": others, "email_sent": request.query_params.get("sent") == "1",
            "email_ready": bool(notify.load_config(db)["email"]["enabled"])}


def _ctx_server(request: Request, db: Database, user: str) -> dict:
    current = request.app.state.settings.public_url or ""
    here = str(request.base_url).rstrip("/")
    return {"current": current, "ip_based": web_server.is_ip(current) if current else False,
            "url": current or (here if here.startswith("https://") else ""),
            "unreachable": request.query_params.get("force") == "1"}


def _ctx_notify(request: Request, db: Database, user: str) -> dict:
    cfg = notify.load_config(db)
    active = {c: notify.active(cfg, c) for c in notify.CHANNELS}
    ch = request.query_params.get("ch") or next((c for c, on in active.items() if on), "")
    ch = ch if ch in notify.CHANNELS else ""
    return {"CHANNELS": notify.CHANNELS, "active": active, "ch": ch, "conf": cfg.get(ch) or {},
            "info": CHANNEL_INFO.get(ch), "fields": notify.CHANNEL_FIELDS.get(ch, [])}


def _ctx_hosts(request: Request, db: Database, user: str) -> dict:
    os_ = request.query_params.get("os") or "linux"
    base = base_url(request)
    return {"os": os_ if os_ in HOST_OS else "linux", "base": base, "url_https": base.startswith("https://") or not request.app.state.settings.require_https,
            "enroll_token": db.get_setting("enroll_token") or "", "client_token": enrollment.client_token(db),
            "win_cmd": lambda token: WINDOWS_CMD.format(base=base, token=token),
            "pending": db.list_pending(),
            "hosts": db.query("SELECT id, hostname, os_pretty FROM hosts ORDER BY first_seen DESC LIMIT 5"),
            "host_count": db.one("SELECT COUNT(*) AS n FROM hosts")["n"]}


def _ctx_proxmox(request: Request, db: Database, user: str) -> dict:
    clusters = [c for c in proxmox.list_clusters(db) if proxmox.configured(c)]
    test = version = None
    wanted = request.query_params.get("test") or ""
    cfg = next((c for c in clusters if str(c["id"]) == wanted), None)
    if cfg:
        test, version = proxmox.check_connection(db, cfg)
    return {"clusters": clusters, "test": test, "test_version": version}


def _ctx_backup(request: Request, db: Database, user: str) -> dict:
    return {"cfg": backup.config(db), "off": offsite.masked(offsite.config(db)), "OFF_TYPES": offsite.TYPES,
            "ENCRYPT_MODES": backup.ENCRYPT_MODES, "phrase_env": bool(os.environ.get("SYSCHECKER_BACKUP_PASSPHRASE")),
            "phrase_set": bool(db.get_setting("backup_passphrase")), "off_preselect": True}


def _ctx_updater(request: Request, db: Database, user: str) -> dict:
    return {"st": selfupdate.status(db), "base": base_url(request)}


CONTEXT = {"welcome": _ctx_welcome, "mfa": _ctx_mfa, "server": _ctx_server, "notify": _ctx_notify,
           "hosts": _ctx_hosts, "proxmox": _ctx_proxmox, "backup": _ctx_backup, "updater": _ctx_updater}


def _page(request: Request, db: Database, user: str, step: str, **extra) -> HTMLResponse:
    """Eine Seite des Assistenten; ``extra`` ergänzt nur einmal Sichtbares (Token, Codes) oder Fehler im Formular."""
    items = setupwizard.steps(db, request.app.state.settings, user)
    keys = setupwizard.WIZARD_KEYS
    pos = keys.index(step)
    ctx = CONTEXT[step](request, db, user) if step in CONTEXT else {}
    return render(request, "setup.html", **{
        "step": step, "pos": pos + 1, "prev": keys[pos - 1] if pos else "", "next": _after(step), "wizard_keys": keys,
        "pages": setupwizard.pages(db, items, step), "head": _head(step, items), "steps": items,
        "progress": setupwizard.progress(items), "dismissed": setupwizard.dismissed(db),
        "intro": setupwizard.first_run(db), **ctx, **extra})


@router.get("/setup", response_class=HTMLResponse)
def setup_page(request: Request, step: str = "", user: str = Depends(web_role("admin")),
               db: Database = Depends(get_db)):
    """Einrichtungsassistent: eine Seite je Schritt, ohne ``step`` geht es dort weiter, wo zuletzt aufgehört wurde."""
    if step in setupwizard.WIZARD_KEYS:
        setupwizard.remember(db, step)
    else:
        step = setupwizard.position(db)
    return _page(request, db, user, step)


@router.post("/setup/later")
def setup_later(user: str = Depends(web_role("admin")), db: Database = Depends(get_db)):
    setupwizard.end_intro(db)
    return redirect("/servers", msg="Weiter geht es jederzeit unter Verwaltung → Einrichtung")


@router.post("/setup/finish")
def setup_finish(user: str = Depends(web_role("admin")), db: Database = Depends(get_db)):
    setupwizard.end_intro(db)
    return redirect("/dashboard")


@router.post("/setup/welcome")
def setup_welcome(language: str = Form("de"), timezone: str = Form(""), user: str = Depends(web_role("admin")),
                  db: Database = Depends(get_db)):
    try:
        name = scheduling.set_timezone(db, timezone)
        adminops.set_default_language(db, user, language)
    except ValueError as e:
        return _to("welcome", err=str(e))
    db.audit(user, "timezone", name)
    if (db.get_user(user)["language"] or language) != language:      # eigene Wahl stünde der neuen Sprache im Weg
        adminops.set_user_language(db, user, user, language)
    return _to(_after("welcome"))


@router.post("/setup/mfa", response_class=HTMLResponse)
def setup_mfa(request: Request, action: str = Form(""), code: str = Form(""), user: str = Depends(web_role("admin")),
              db: Database = Depends(get_db)):
    row = db.get_user(user)
    if row["mfa_method"]:
        return _to("mfa", msg="Zwei-Faktor-Anmeldung ist schon aktiv")
    if action == "totp_start":
        db.execute("UPDATE users SET totp_pending = ? WHERE username = ?", (mfa.new_totp_secret(), user))
        return _to("mfa")
    if action == "email_start":
        problem = send_mfa_mail(request, row)
        return _to("mfa", err=problem) if problem else _to("mfa", msg="Code wurde per E-Mail verschickt", extra="&sent=1")
    if action == "totp_confirm":
        codes, problem = confirm_totp(request, db, user, code), TOTP_WRONG
    elif action == "email_confirm":
        codes, problem = confirm_email(request, db, user, code), "Code ungültig oder abgelaufen"
    else:
        return _to("mfa")
    if codes is None:
        return _to("mfa", err=problem, extra="&sent=1" if action == "email_confirm" else "")
    return _page(request, db, user, "mfa", recovery_codes=codes)


@router.post("/setup/server")
def setup_server(request: Request, url: str = Form(""), action: str = Form("save"),
                 user: str = Depends(web_role("admin")), db: Database = Depends(get_db)):
    settings = request.app.state.settings
    try:
        url = web_server.check_url(url, settings)
    except ValueError as e:
        return _to("server", err=str(e))
    problem = web_server.probe(url)
    if problem and action != "force":
        return _to("server", err=f"{url} vom Server aus nicht erreichbar: {problem}", extra="&force=1")
    if url != settings.public_url:
        web_server.set_url(db, settings, user, url)
    return _to(_after("server"), msg="Adresse gespeichert")


@router.post("/setup/notify")
async def setup_notify(request: Request, user: str = Depends(web_role("admin")), db: Database = Depends(get_db)):
    """Dienst speichern und testen. Neu eingeschaltet wird er erst, wenn die Testnachricht verschickt ist."""
    form = await request.form()
    ch = str(form.get("channel") or "")
    if ch not in notify.CHANNELS:
        raise HTTPException(status_code=404)
    was_on = notify.active(notify.load_config(db), ch)
    here, base = f"&ch={ch}", base_url(request)
    try:
        save_channel(db, user, ch, form, was_on, None, base)
        await run_in_threadpool(request.app.state.notifier.send_test, ch)
    except Exception as e:  # noqa: BLE001 - Fehler dem Admin anzeigen
        return _to("notify", err=f"Test fehlgeschlagen: {e}", extra=here)
    if not was_on:
        save_channel(db, user, ch, form, True, None, base)
    return _to("notify", msg=f"Testnachricht über {notify.CHANNELS[ch]} verschickt", extra=here)


@router.post("/setup/pending/{pid}/approve")
def setup_approve(pid: str, user: str = Depends(web_role("admin")), db: Database = Depends(get_db)):
    try:
        _, hostname = adminops.pending_action(db, user, pid, "approve")
    except LookupError:
        return _to("hosts", err="Diese Registrierung gibt es nicht mehr")
    return _to("hosts", msg=f"{hostname} freigegeben – Inventar folgt in wenigen Sekunden")


@router.post("/setup/proxmox")
async def setup_proxmox(request: Request, user: str = Depends(web_role("admin")), db: Database = Depends(get_db)):
    form = {k: str(v) for k, v in (await request.form()).items() if k in ("name", "url", "token_id", "token_secret")}
    if not all(form.get(k, "").strip() for k in ("name", "url", "token_id", "token_secret")):
        return _to("proxmox", err="Name, Adresse, Token-ID und Secret ausfüllen")
    try:
        cfg = await run_in_threadpool(proxmox.cluster_from_form, db, {**form, "fetch_fingerprint": "1"})
        await run_in_threadpool(lambda: proxmox.ProxmoxClient(cfg, timeout=10).version())
    except (ValueError, proxmox.ProxmoxError) as e:
        return _to("proxmox", err=str(e))
    cid = proxmox.save_cluster(db, cfg)
    db.audit(user, "proxmox.config", f"{cfg['name']}: {cfg['url']}")
    return _to("proxmox", extra=f"&test={cid}")


@router.post("/setup/backup")
async def setup_backup(request: Request, user: str = Depends(web_role("admin")), db: Database = Depends(get_db)):
    form = dict(await request.form())
    action = form.get("action") or ""
    try:
        if action == "settings":
            adminops.save_backup_settings(db, user, form.get("enabled") == "1", str(form.get("time") or "02:30"),
                                          int(form.get("keep_days") or 14), str(form.get("encrypt") or "off"),
                                          str(form.get("passphrase") or ""), str(form.get("passphrase2") or ""))
            return _to("backup", msg="Gespeichert")
        was_on = bool(offsite.config(db)["enabled"])
        cfg = offsite.save_config(db, form)
        db.audit(user, "backup.offsite", f"{cfg['type']} {'an' if cfg['enabled'] else 'aus'}")
        if action not in ("keyscan", "test"):
            return _to("backup", msg="Gespeichert")
        try:
            ok, text = await run_in_threadpool(adminops.offsite_action, db, request.app.state.settings, action)
        except (offsite.OffsiteError, OSError):
            if not was_on:                         # eingeschaltet wird nur ein Ort, der den Test bestanden hat
                offsite.save_config(db, {**offsite.config(db), **{k: "" for k in offsite.SECRETS}, "enabled": ""})
            raise
    except (ValueError, offsite.OffsiteError, OSError) as e:
        return _to("backup", err=str(e))
    return _to("backup", **({"msg": text} if ok else {"err": text}))


@router.post("/setup/updater", response_class=HTMLResponse)
def setup_updater(request: Request, action: str = Form(""), keys: str = Form(""),
                  user: str = Depends(web_role("admin")), db: Database = Depends(get_db)):
    if action == "signers":
        try:
            selfupdate.set_signers(db, keys, user)
        except ValueError as e:                    # Eingabe behalten – außer jemand hat den privaten Schlüssel eingefügt
            return _page(request, db, user, "updater", sign_error=str(e),
                         sign_input="" if "PRIVATE KEY" in keys else keys[:4000])
        return _to("updater", msg="Schlüssel gespeichert")
    token = selfupdate.new_token(db)
    db.audit(user, "system.updater_token", "neu erzeugt")
    return _page(request, db, user, "updater", token=token)


@router.post("/setup/dismiss")
def setup_dismiss(user: str = Depends(web_role("admin")), db: Database = Depends(get_db)):
    setupwizard.set_dismissed(db, True, user)
    return redirect("/dashboard", msg="Hinweis ausgeblendet – die Einrichtung findest du unter Verwaltung → Einrichtung")


@router.post("/setup/show")
def setup_show(user: str = Depends(web_role("admin")), db: Database = Depends(get_db)):
    setupwizard.set_dismissed(db, False, user)
    return redirect("/setup?step=done", msg="Hinweis auf dem Dashboard wieder an")


@api_router.get("/setup")
def api_setup(request: Request, user: str = Depends(api_role("admin")), db: Database = Depends(get_db)):
    """Einrichtung: Schritte mit erkanntem Stand (``done``), optionale Schritte, Fortschritt der Pflichtschritte und
    ob der Hinweis auf dem Dashboard ausgeblendet ist."""
    items = setupwizard.steps(db, request.app.state.settings, user)
    return {"steps": items, "progress": setupwizard.progress(items), "dismissed": setupwizard.dismissed(db)}


@router.get("/help", response_class=HTMLResponse)
def help_page(request: Request, user: str = Depends(web_role("viewer")), db: Database = Depends(get_db)):
    """Hilfe-Center: erste Schritte, alle Bereiche, Begriffe, häufige Fragen (Inhalt: helpcontent.py)."""
    me = current_user(request) or {}
    lang = i18n.remember(request, me)
    setup = None
    if me.get("role") == "admin":
        setup = setupwizard.progress(setupwizard.steps(db, request.app.state.settings, user))
    role = me.get("role") or "viewer"
    return render(request, "help.html", help=helpcontent.center(lang, role), setup=setup,
                  manuals=manuals.index(lang, role))


@router.get("/help/panel", response_class=HTMLResponse)
def help_panel(request: Request, path: str = "/", user: str = Depends(web_role("viewer"))):
    """Inhalt der Hilfe-Seitenleiste zur Seite ``path`` (wird beim Öffnen nachgeladen)."""
    me = current_user(request) or {}
    lang = i18n.remember(request, me)
    return render(request, "_help_panel.html", page_help=helpcontent.for_path(path[:300], lang),
                  manual=manuals.link_for_page(helpcontent.key_for(path[:300]), lang, me.get("role") or "viewer"))


@router.get("/help/handbuch/{slug}", response_class=HTMLResponse)
def manual_page(request: Request, slug: str, user: str = Depends(web_role("viewer"))):
    """Handbuch: eine Anleitung aus docs/ (manuals.py) – ohne Internet und ohne Zugriff auf das Repository."""
    me = current_user(request) or {}
    lang = i18n.remember(request, me)
    role = me.get("role") or "viewer"
    if slug not in manuals.MANUALS:
        raise HTTPException(status_code=404, detail="Diese Anleitung gibt es nicht")
    if not manuals.allowed(slug, role):
        raise HTTPException(status_code=403, detail="Diese Anleitung ist nur für Admins")
    return render(request, "manual.html", doc=manuals.page(slug, lang), manuals=manuals.index(lang, role))
