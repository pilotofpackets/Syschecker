"""Web-Oberfläche (serverseitig gerendert, ohne JavaScript-Framework)."""

from __future__ import annotations

import hashlib
import logging
import re
import time
from collections import Counter, defaultdict
from pathlib import Path
from urllib.parse import quote

from fastapi import APIRouter, Depends, Form, HTTPException, Request
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.templating import Jinja2Templates
from jinja2 import FileSystemLoader

from . import __version__, adminops, assets, dates, plural, auth_ext, drift, enrollment, hostactions, hostplan, i18n, installers, mfa, notify, pbs, pvemon, signing, userexpiry, usertz, webi18n
from .api import DIAG_TOPICS, PROFILE_NAME_RE, ROLE_FILTERS, diag_topics_for, host_status, offline_reasons, select_hosts, validate_job
from .cryptutil import is_crypt_hash, sha512_crypt
from .groups import list_groups
from .permissions import allowed_hosts, require_host, require_machine
from .db import JOB_TYPES, ROLES, Database, has_role
from .seclog import KINDS as SECLOG_KINDS
from .vms import ACTIONS as VM_ACTIONS
from .deps import MFA_COOKIE, SESSION_COOKIE, current_user, get_db, get_settings, require_web_user, web_role
from .provisioning import base_url, default_profile_name
from .security import (burn_password_time, hash_password, local_path, needs_rehash, sign_session, slow_down,
                       verify_password, verify_session)
from .plural import count as pl_count

router = APIRouter(include_in_schema=False)
log = logging.getLogger("syschecker.web")
FORM_RE = re.compile(r"<form(?=[\s>])(?![^>]*(?:autocomplete=|data-nodraft))")


class _Loader(FileSystemLoader):
    """Jedes Formular bekommt autocomplete="off": Sonst setzt der Browser nach dem Neuladen selbst Werte ein – nach
    Position, bei nachträglich ergänzten Zeilen und Listen also ins falsche Feld. Das macht SC.forms (_app_js.html)."""
    def get_source(self, environment, template):
        source, name, uptodate = super().get_source(environment, template)
        return FORM_RE.sub('<form autocomplete="off"', source), name, uptodate


templates = Jinja2Templates(directory=str(Path(__file__).parent / "templates"))
templates.env.loader = _Loader(str(Path(__file__).parent / "templates"))


# --------------------------------------------------------------------------
# Template-Filter
# --------------------------------------------------------------------------

def _ago(ts: int | None) -> str:
    if not ts:
        return "nie"
    diff = int(time.time() - ts)
    if diff < 5:
        return "gerade eben"
    if diff < 60:
        return f"vor {diff} s"
    if diff < 3600:
        return f"vor {diff // 60} min"
    if diff < 86400:
        return f"vor {diff // 3600} h"
    return f"vor {diff // 86400} d"


def _dt(ts: int | None) -> str:
    return usertz.fmt(ts, "%d.%m.%Y %H:%M")             # Zeitzone des Benutzers (Konto → Browser → Server)


def _clock(ts: int | None) -> str:
    """Genaue Uhrzeit in der Zeitzone des Benutzers: heute „14:32:05“, gestern „gestern 14:32“, sonst
    „12.11.2026 14:32“."""
    if not ts:
        return "–"
    when, today = usertz.local(ts), usertz.local(time.time())
    if when.date() == today.date():
        return when.strftime("%H:%M:%S")
    if (today.date() - when.date()).days == 1:
        return i18n.t("gestern") + " " + when.strftime("%H:%M")
    return dates.moment(when)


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


def _took(seconds) -> str:
    """Laufzeit eines Jobs: „42 s“, „14 min 40 s“, „1 h 03 min“."""
    s = max(0, int(seconds or 0))
    if s < 60:
        return f"{s} s"
    if s < 3600:
        return f"{s // 60} min {s % 60:02d} s"
    return f"{s // 3600} h {s % 3600 // 60:02d} min"


templates.env.filters.update(took=_took)
templates.env.filters["stamp"] = lambda v: _dt(dates.unix(v))   # Text eines Zeitpunkts (HTTP, ISO) -> wie dt
templates.env.filters["day"] = dates.day                 # JJJJ-MM-TT -> TT.MM.JJJJ (englisch: unverändert)
templates.env.filters["count"] = plural.count             # „3 Tagen“ statt „3 Tag(en)“ – siehe plural.py
templates.env.filters.update(ago=_ago, dt=_dt, clock=_clock, bytes=_bytes, duration=_duration, urlq=lambda s: quote(str(s), safe=""),
                             logtime=usertz.log_text)         # Protokolle: Uhrzeiten in der Zeitzone des Benutzers
templates.env.globals.update(harmless_unit=drift.harmless_failed_unit)
templates.env.tests["harmless_for"] = lambda unit, host: drift.harmless_failed_unit(host, unit)
templates.env.globals.update(JOB_TYPES=JOB_TYPES, DIAG_TOPICS=DIAG_TOPICS, diag_topics_for=diag_topics_for,
                             ROLE_FILTERS=ROLE_FILTERS, SECLOG_KINDS=SECLOG_KINDS,
                             version=__version__)


def _ago_en(ts: int | None) -> str:
    if not ts:
        return "never"
    diff = int(time.time() - ts)
    if diff < 5:
        return "just now"
    if diff < 60:
        return f"{diff} s ago"
    if diff < 3600:
        return f"{diff // 60} min ago"
    if diff < 86400:
        return f"{diff // 3600} h ago"
    return f"{diff // 86400} d ago"


def _dt_en(ts: int | None) -> str:
    return usertz.fmt(ts, "%Y-%m-%d %H:%M")


webi18n.EN_FILTERS.update(ago=_ago_en, dt=_dt_en, day=dates.day_iso, stamp=lambda v: _dt_en(dates.unix(v)))
# Englische Seiten: zweite Umgebung (Vorlagen beim Kompilieren übersetzt, eigener Cache), gleiche Globals
templates_en = Jinja2Templates(env=webi18n.english_environment(templates.env))
templates.env.globals["t"] = i18n.t


templates.env.globals.update(ASSET_V=assets.css_version(), app_js=assets.app_js_url)


def _percent(text) -> int | None:
    from .vmpolicy import progress_percent
    return progress_percent(text)


templates.env.filters["percent"] = _percent

templates.env.globals["tz_label"] = usertz.label       # Fußzeile/Konto: „Europe/Berlin (CEST)“
templates.env.globals["TZ_NAMES"] = usertz.names
templates.env.globals["profile_summary"] = hostplan.profile_summary   # Bauplan: gesperrte Werte „aus Profil“


def sec_counts(request) -> dict:
    """Kennzahlen für die Unternavigation „Sicherheit“: {Bereich: (Zahl, Ton, Erklärung)}."""
    db = request.app.state.db
    day = int(time.time()) - 86400
    out = {}
    avg = db.one("SELECT ROUND(AVG(baseline_score)) AS a FROM hosts WHERE baseline_score IS NOT NULL")["a"]
    if avg is not None:
        out["baseline"] = (int(avg), "ok" if avg >= 90 else "warn" if avg >= 70 else "crit", "Durchschnitt von 100 Punkten")
    rows = db.query("SELECT host_id FROM cis_results")
    if rows:
        from . import cis
        scores = [s["score"] for s in (cis.host_summary(db, r["host_id"]) for r in rows) if s["score"] is not None]
        if scores:
            a = round(sum(scores) / len(scores))
            out["cis"] = (a, "ok" if a >= 90 else "warn" if a >= 70 else "crit", "Durchschnitt erfüllter CIS-Regeln in %")
    n = db.one("SELECT COUNT(DISTINCT advisory_id) AS n FROM vuln_hits")["n"]
    out["vulns"] = (n, "crit", "Sicherheitsmeldungen auf den Maschinen")
    n = db.one("SELECT COUNT(*) AS n FROM host_seclog WHERE ts >= ? AND severity IN ('critical', 'warning')", (day,))["n"]
    out["seclog"] = (n, "warn", "auffällige Ereignisse in 24 Stunden")
    n = db.one("SELECT COUNT(*) AS n FROM host_users WHERE (password = 'empty' AND login = 1) OR "
               "(system = 1 AND key_count > 0 AND name != 'root')")["n"]
    out["accounts"] = (n, "crit", "auffällige Konten")
    n = db.one("SELECT COUNT(*) AS n FROM file_changes WHERE ts >= ?", (day,))["n"]
    out["files"] = (n, "", "Änderungen in 24 Stunden")
    n = db.one("SELECT COUNT(DISTINCT host_id || '/' || rule_id) AS n FROM min_version_hits")["n"]
    out["min"] = (n, "crit", "Maschinen unter einer Mindestversion")
    from . import health
    warn = health.config(db)["cert_warn"]
    n = sum(1 for c in health.fleet_certs(db) if c["days"] <= warn)
    out["certs"] = (n, "warn", f"laufen in {warn} Tagen ab oder sind abgelaufen")
    return out


templates.env.globals["sec_counts"] = sec_counts           # Daten mit festen Texten (z. B. Kommentar einer Standardliste)


def _fix_globals() -> None:
    from . import fixes, pkgcatalog, windows

    def win_groups(request):
        return [(cat, [{"name": windows.program_key(p), "label": p["label"],
                        "description": f"{windows.MANAGERS[p['manager']]}: {p['package_id']}"} for p in items])
                for cat, items in windows.grouped_programs(request.app.state.db)]
    templates.env.globals.update(win_groups=win_groups, WIN_EDITIONS=windows.EDITIONS,
                                 win_cfg=lambda request: windows.masked(windows.config(request.app.state.db)),
                                 fix_for=fixes.for_issue, CHECK_FIX=fixes.CHECK_FIX,
                                 pkg_groups=lambda request: pkgcatalog.grouped(request.app.state.db),
                                 pkg_unlisted=lambda request, pkgs: pkgcatalog.unlisted(request.app.state.db, pkgs),
                                 pbs_state=lambda request, vmid: pbs.vm_backup_state(request.app.state.db, vmid),
                                 ipam_form=_ipam_form, ipam_entry=_ipam_entry)


def _ipam_entry(request, address: str) -> dict | None:
    """Bauplan: steht die Adresse im IPAM? None = kein IPAM angebunden."""
    from . import ipam
    db = request.app.state.db
    if not ipam.configured(ipam.config(db)):
        return None
    ip = ipam.norm(address)
    hit = ipam.lookup(db).get(ip)
    net = ipam.network_of(db, ip)
    return {"found": bool(hit), "name": (hit or {}).get("name") or (hit or {}).get("description") or "",
            "network": ipam.network_label(net) if net else "", "short": ipam.short}


def _ipam_form(request) -> dict:
    """Bauplan: Netze aus dem letzten IPAM-Abgleich für die Auswahl „Netz aus dem IPAM“."""
    from . import ipam
    db = request.app.state.db
    cfg = ipam.config(db)
    if not ipam.configured(cfg):
        return {"networks": [], "register": False}
    return {"register": cfg["register"],
            "networks": [{"id": n["id"], "label": ipam.network_label(n), "prefix": n["prefix"], "family": n["family"],
                          "gateway": n["gateway"], "vlan": n.get("vlan") or "", "reserved": n.get("reserved")}
                         for n in ipam.networks(db)]}


_fix_globals()


def row_state(h: dict, client: bool = False) -> tuple[str, str, str]:
    """Zustand einer Hostzeile für Farbe und Badge: (CSS-Klasse, Beschriftung, Tooltip).
    maint (grau) = Wartung, down (rot) = offline bzw. Client verwaist, warn (gelb) = online mit offenen Punkten,
    idle = Client gerade nicht verbunden (normal), new = noch kein Bericht, ok (grün) = alles in Ordnung."""
    if (h.get("maintenance_until") or 0) > time.time():
        return "maint", "Wartung", (h.get("maintenance_reason") or "")
    if client and h.get("orphaned"):
        return "down", "verwaist", "meldet sich seit Langem nicht mehr"
    if not client and h.get("status") == "offline":
        return "down", "offline", "; ".join(h.get("offline_reasons") or [])
    if h.get("status") == "new":
        return "new", "neu", "noch kein Bericht"
    open_points = [label for key, label in (("security_count", "Sicherheitsupdates"), ("update_count", "Updates"),
                                            ("reboot_required", "Neustart"), ("health_crit", "Warnungen"),
                                            ("health_warn", "Warnungen"), ("drift_count", "Abweichungen"),
                                            ("container_problems", "Container"), ("vuln_count", "Lücken"))
                   if h.get(key)]
    if open_points:
        return "warn", open_points[0], ", ".join(dict.fromkeys(open_points))
    if client and h.get("status") == "away":
        return "idle", "nicht verbunden", "normal für Clients"
    return "ok", "OK", "alles in Ordnung"


def render(request: Request, template: str, **ctx) -> HTMLResponse:
    if "user" not in ctx:
        ctx["user"] = current_user(request)
    role = (ctx["user"] or {}).get("role")
    if "can" not in ctx:
        ctx["can"] = lambda required: has_role(role, required)
    ctx["ROLES"] = ROLES
    ctx["row_state"] = row_state
    ctx.setdefault("flash", request.query_params.get("msg"))
    ctx.setdefault("error", request.query_params.get("err"))
    ctx.setdefault("now_ts", int(time.time()))
    if ctx["user"] and "open_alerts" not in ctx:          # Kopfzeile: offene (unbestätigte) Alarme
        try:
            from . import oncall
            ctx["open_alerts"] = oncall.open_count(request.app.state.db)
        except Exception:  # noqa: BLE001
            ctx["open_alerts"] = 0
    ctx.setdefault("ACTIONS", VM_ACTIONS)
    if "agent_versions" not in ctx:           # Fußzeile: aktuelle Versionen auf jeder Seite
        st = request.app.state.settings
        ctx["agent_versions"] = (signing.agent_release(st).get("version") or "–",
                                 signing.windows_release(st).get("version") or "–",
                                 signing.macos_release(st).get("version") or "–")
    theme = (ctx["user"] or {}).get("theme") if ctx["user"] else request.cookies.get("theme", "")
    ctx.setdefault("theme", theme if theme in THEMES else "")
    lang = i18n.remember(request, ctx["user"])        # Konto → Cookie/Browser (Anmeldeseite) → Standard des Servers
    ctx["user_tz"] = usertz.remember(request, ctx["user"])   # Konto → Browser → Server
    ctx["lang"] = lang
    if "nav_area" not in ctx:                          # Bereichsfarbe und Symbol im Seitenkopf
        from . import helpcontent
        ctx["nav_area"], ctx["page_icon"] = helpcontent.page_meta(request.url.path)
    ctx["LANG_NAMES"] = i18n.NAMES
    ctx.setdefault("default_language", i18n.default_language(request.app.state.db))
    if template == "login.html":
        acfg = auth_ext.config(request.app.state.db)
        ctx.setdefault("sso_label", acfg["oidc_label"] if acfg["oidc_enabled"] else "")
        ctx.setdefault("ldap_on", acfg["ldap_enabled"])
    if lang == "en":
        webi18n.sync_filters(templates.env, templates_en.env)    # Module ergänzen Filter beim Import
        return _icons(templates_en.TemplateResponse(request, template, ctx))
    return _icons(templates.TemplateResponse(request, template, ctx))


def _icons(resp: HTMLResponse) -> HTMLResponse:
    """Emoji im sichtbaren Text gegen einheitliche Symbole tauschen (emojiicons.py)."""
    from . import emojiicons
    body = resp.body.decode("utf-8")
    new = emojiicons.process(body, templates.env)
    if new is not body and new != body:
        resp.body = new.encode("utf-8")
        resp.headers["content-length"] = str(len(resp.body))
    return resp


THEMES = {"": "System", "light": "Hell", "dark": "Dunkel"}


@router.post("/account/language")
def account_language(request: Request, language: str = Form(""), db: Database = Depends(get_db)):
    """Sprache wählen (de, en oder leer = Standard des Servers) – beim Benutzer gespeichert, zusätzlich als Cookie
    für die Anmeldeseite."""
    if language not in ("", *i18n.LANGS):
        raise HTTPException(status_code=400, detail="Sprache: de, en oder leer")
    user = current_user(request)
    if user:
        adminops.set_user_language(db, user["username"], user["username"], language)
    resp = RedirectResponse(_back(request), status_code=303)
    if language:
        resp.set_cookie(i18n.LANG_COOKIE, language, max_age=365 * 86400, samesite="strict", httponly=True,
                        secure=request.app.state.settings.secure_cookies)
    else:
        resp.delete_cookie(i18n.LANG_COOKIE)
    return resp


@router.post("/account/timezone")
def account_timezone(request: Request, timezone: str = Form(""), db: Database = Depends(get_db)):
    """Zeitzone für die Anzeige: IANA-Name (z. B. Europe/Berlin = MEZ/MESZ) oder leer = automatisch (Browser)."""
    user = current_user(request)
    if not user:
        raise HTTPException(status_code=401)
    timezone = timezone.strip()
    if timezone and not usertz.valid(timezone):
        return RedirectResponse(_back(request) + ("&" if "?" in _back(request) else "?") + "err=" +
                                quote(f"Unbekannte Zeitzone: {timezone} (z. B. Europe/Berlin)"), status_code=303)
    db.update_user(user["username"], timezone=timezone)
    return RedirectResponse(_back(request), status_code=303)


def _back(request: Request) -> str:
    """Zurück zur aufrufenden Seite – nur Pfad und Query, nie auf fremde Seiten."""
    from urllib.parse import urlsplit
    ref = urlsplit(request.headers.get("referer") or "/")
    return local_path(ref.path) + (f"?{ref.query}" if ref.query else "")


@router.post("/account/theme")
def account_theme(request: Request, theme: str = Form(""), db: Database = Depends(get_db)):
    """Design wählen (Hell, Dunkel oder wie das System) – beim Benutzer gespeichert, zusätzlich als Cookie
    für die Anmeldeseite."""
    if theme not in THEMES:
        raise HTTPException(status_code=400, detail="Design: light, dark oder leer")
    user = current_user(request)
    if user:
        db.execute("UPDATE users SET theme = ? WHERE username = ?", (theme, user["username"]))
    resp = RedirectResponse(_back(request), status_code=303)
    resp.set_cookie("theme", theme, max_age=365 * 86400, samesite="strict", httponly=True,
                    secure=request.app.state.settings.secure_cookies)
    return resp


def _visible_token(request: Request, token: str | None) -> str:
    """Tokens sind Geheimnisse: nur Admins sehen sie im Klartext."""
    user = current_user(request) or {}
    return (token or "") if has_role(user.get("role"), "admin") else "<TOKEN>"


def redirect(url: str, msg: str | None = None, err: str | None = None) -> RedirectResponse:
    url, hash_, fragment = url.partition("#")           # Meldung vor den Anker, sonst kommt sie nicht an
    sep = "&" if "?" in url else "?"
    if msg:
        url += f"{sep}msg={quote(msg)}"
    elif err:
        url += f"{sep}err={quote(err)}"
    return RedirectResponse(url + hash_ + fragment, status_code=303)


# --------------------------------------------------------------------------
# Login
# --------------------------------------------------------------------------

@router.get("/login", response_class=HTMLResponse)
def login_form(request: Request, next: str = "/"):
    return render(request, "login.html", next=next, user=None)


def _confirm_password(db: Database, row: dict, password: str) -> bool:
    """Passwort zur Bestätigung (Konto-Seite): lokal gegen den Hash, LDAP-Konten gegen das Verzeichnis."""
    if (row.get("source") or "local") == "local":
        return verify_password(password, row["password_hash"])
    if row.get("source") == "ldap":
        try:
            info = auth_ext.ldap_authenticate(auth_ext.config(db), row["username"], password)
        except auth_ext.AuthError:
            return False
        return bool(info) and info["username"] == row["username"]
    return False


def _start_session(request: Request, row: dict, target: str, settings, via_page: bool = False):
    if target == "/" and row["role"] == "admin":
        from . import setupwizard
        if setupwizard.first_run(request.app.state.db):          # frisch installiert: durch die Einrichtung führen
            target = "/setup"
    request.app.state.db.touch_login(row["username"])
    request.app.state.db.ip_login_ok(row["username"], request.client.host if request.client else "")
    request.app.state.db.audit(row["username"], "login", request.client.host if request.client else "")
    if via_page:
        # Rücksprung vom Identity Provider (fremde Seite): ein Redirect würde das SameSite=Strict-Cookie beim
        # nächsten Aufruf noch nicht mitschicken – eine eigene Seite leitet weiter, dann ist es dabei
        from html import escape
        resp = HTMLResponse(f'<!doctype html><meta http-equiv="refresh" content="0;url={escape(target)}">'
                            f'<a href="{escape(target)}">Weiter</a>')
    else:
        resp = RedirectResponse(target, status_code=303)
    resp.set_cookie(SESSION_COOKIE, sign_session(f"{row['username']}:{row['session_gen']}",
                                                 request.app.state.session_secret),
                    httponly=True, samesite="strict", secure=settings.secure_cookies, max_age=12 * 3600)
    resp.delete_cookie(MFA_COOKIE)
    return resp


def send_mfa_mail(request: Request, row: dict) -> str | None:
    """Schickt einen Anmeldecode per E-Mail. Liefert eine Fehlermeldung oder None."""
    cfg = notify.load_config(request.app.state.db)
    if not cfg["email"]["enabled"] or not cfg["email"]["host"]:
        return "E-Mail-Versand ist nicht eingerichtet (Benachrichtigungen → E-Mail)"
    if not row["email"]:
        return "Für dieses Konto ist keine E-Mail-Adresse hinterlegt"
    code = mfa.issue_email_code(request.app.state.db, row["username"])
    try:
        lang = i18n.user_language(request.app.state.db, row)
        request.app.state.notifier.email_transport(
            cfg["email"], [row["email"]], i18n.t("[syschecker] Dein Anmeldecode", lang),
            i18n.t(f"Dein Anmeldecode für syschecker: {code}", lang) + "\n\n" + i18n.t(
                "Gültig für 10 Minuten. Falls du dich nicht anmelden wolltest, ändere bitte dein Passwort.", lang))
    except Exception as e:  # noqa: BLE001 - Versandfehler anzeigen
        return f"E-Mail konnte nicht gesendet werden: {e}"
    return None


def check_credentials(request: Request, db: Database, settings, username: str, password: str,
                      via: str = "") -> tuple[dict | None, str, int, dict]:
    """Benutzer und Passwort prüfen wie beim Web-Login (Adress- und Kontosperre, LDAP, Audit, Fehlversuche).
    Liefert (Benutzer, Fehlertext, HTTP-Status, Zusatzangaben); bei Erfolg (row, "", 200, {}). Der zweite Faktor
    wird danach geprüft. `via` landet im Audit-Log (z. B. "App")."""
    row = db.get_user(username.strip().lower())
    ip = request.client.host if request.client else ""
    where = f"{ip} ({via})" if via else ip
    ip_until = db.ip_locked_until(ip)
    if ip_until:
        slow_down()
        db.audit(username.strip()[:64], "login.ip_locked", where)
        return None, _ip_locked_message(ip_until), 429, {"locked_until": ip_until}
    # Kontosperre gilt nicht für Adressen, von denen sich der Benutzer schon erfolgreich angemeldet hat – sonst
    # könnte jeder, der den Namen kennt, ein Admin-Konto mit gelegentlichen Fehlversuchen dauerhaft aussperren
    if row and (row.get("locked_until") or 0) > time.time() and not db.ip_known(row["username"], ip):
        slow_down()
        db.audit(row["username"], "login.locked", where)
        return None, _locked_message(row["locked_until"]), 423, {"locked_until": row["locked_until"]}
    source = (row or {}).get("source") or "local"
    if row and source == "local":
        ok = verify_password(password, row["password_hash"])
        if ok and needs_rehash(row["password_hash"]):       # gleiches Passwort, mehr Runden: Sitzungen bleiben gültig
            db.execute("UPDATE users SET password_hash = ? WHERE username = ? AND password_hash = ?",
                       (hash_password(password), row["username"], row["password_hash"]))
    else:
        ok = False
        burn_password_time(password)
    acfg = auth_ext.config(db)
    if not ok and acfg["ldap_enabled"] and (not row or source == "ldap"):
        # Verzeichniskonto: lokale Konten gleichen Namens haben Vorrang (Notfallzugang)
        try:
            info = auth_ext.ldap_authenticate(acfg, username.strip(), password)
            if info:
                access = auth_ext.map_access(acfg, info["groups"])
                if not access:
                    db.audit(info["username"], "login.denied", f"{where}: keine freigegebene LDAP-Gruppe")
                    return None, ("Anmeldung korrekt, aber dein Konto ist in keiner für syschecker freigegebenen "
                                  "Gruppe – wende dich an einen Admin"), 403, {}
                row = auth_ext.provision(db, "ldap", info["username"], info["email"], access)
                ok = True
        except auth_ext.AuthError as e:
            log.warning("LDAP-Anmeldung %s: %s", username.strip()[:64], e)
            return None, f"Anmeldung über das Verzeichnis gerade nicht möglich: {e}", 502, {}
    if not ok or not db.user_active(row):
        slow_down()
        db.audit(username.strip()[:64], "login.failed", where)
        if row:
            _count_failure(request, db, row, settings, ip)
        else:
            _count_ip_failure(request, db, settings, ip)
        return None, "Benutzername oder Passwort falsch", 401, {}
    return row, "", 200, {}


@router.post("/login")
def login(request: Request, username: str = Form(...), password: str = Form(...), next: str = Form("/"),
          db: Database = Depends(get_db), settings=Depends(get_settings)):
    row, error, _, _ = check_credentials(request, db, settings, username, password)
    if not row:
        return render(request, "login.html", next=next, user=None, error=error)
    target = local_path(next)
    if not row["mfa_method"]:
        return _start_session(request, row, target, settings)
    # Passwort korrekt, zweiter Faktor fehlt noch: kurzlebiges, signiertes Zwischen-Cookie
    if row["mfa_method"] == "email":
        problem = send_mfa_mail(request, row)
        if problem:
            return render(request, "login.html", next=next, user=None,
                          error=f"{problem}. Nutze einen Wiederherstellungscode oder wende dich an einen Admin.",
                          mfa_step=True, mfa_method="email")
    resp = render(request, "login.html", next=target, user=None, mfa_step=True, mfa_method=row["mfa_method"])
    resp.set_cookie(MFA_COOKIE, sign_session(f"{row['username']}:{row['session_gen']}:mfa",
                                             request.app.state.session_secret, ttl=300),
                    httponly=True, samesite="strict", secure=settings.secure_cookies, max_age=300)
    return resp


def _locked_message(until: int) -> str:
    minutes = max(1, int((until - time.time() + 59) // 60))
    return f"Konto nach zu vielen Fehlversuchen vorübergehend gesperrt – noch {minutes} min oder ein Admin entsperrt es"


def _ip_locked_message(until: int) -> str:
    minutes = max(1, int((until - time.time() + 59) // 60))
    return f"Zu viele Fehlversuche von dieser Adresse – noch {minutes} min gesperrt oder ein Admin gibt sie frei"


def _count_ip_failure(request: Request, db: Database, settings, ip: str) -> None:
    until = db.ip_failed(ip, settings.ip_lock_after, settings.ip_lock_minutes)
    if until:
        db.audit(None, "login.ip_lock", f"{ip}, bis {usertz.fmt(until, '%H:%M', usertz.server_zone(db))}")
        request.app.state.notifier.emit("account_locked", f"Adresse {ip} für Anmeldungen gesperrt",
                                        f"{settings.ip_lock_after} Fehlversuche innerhalb einer Stunde. "
                                        f"Gesperrt für {settings.ip_lock_minutes} min.")


def _count_failure(request: Request, db: Database, row: dict, settings, ip: str) -> None:
    _count_ip_failure(request, db, settings, ip)
    if db.ip_known(row["username"], ip) and (row.get("locked_until") or 0) > time.time():
        return                      # bekannte Adresse während einer Sperre: Sperre nicht verlängern
    until = db.login_failed(row["username"], settings.lock_after, settings.lock_minutes)
    if until:
        db.audit(row["username"], "login.lock", f"{ip}, bis {usertz.fmt(until, '%H:%M', usertz.server_zone(db))}")
        request.app.state.notifier.emit("account_locked", f"Web-Konto {row['username']} gesperrt",
                                        f"Zu viele Fehlversuche, zuletzt von {ip or 'unbekannt'}. "
                                        f"Gesperrt für {settings.lock_minutes} min.")


@router.post("/login/2fa")
def login_2fa(request: Request, code: str = Form(...), next: str = Form("/"), db: Database = Depends(get_db),
              settings=Depends(get_settings)):
    payload = verify_session(request.cookies.get(MFA_COOKIE, ""), request.app.state.session_secret)
    parts = (payload or "").rsplit(":", 2)
    row = db.get_user(parts[0]) if len(parts) == 3 and parts[2] == "mfa" else None
    if not row or not db.user_active(row) or str(row["session_gen"]) != parts[1]:
        return render(request, "login.html", next="/", user=None, error="Anmeldung abgelaufen, bitte erneut anmelden")
    target = local_path(next)
    ip = request.client.host if request.client else ""
    if db.ip_locked_until(ip):
        return render(request, "login.html", next="/", user=None, error=_ip_locked_message(db.ip_locked_until(ip)))
    if (row.get("locked_until") or 0) > time.time() and not db.ip_known(row["username"], ip):
        return render(request, "login.html", next="/", user=None, error=_locked_message(row["locked_until"]))
    if not mfa.verify_second_factor(db, row["username"], code):
        slow_down()
        ip = request.client.host if request.client else ""
        db.audit(row["username"], "login.mfa_failed", ip)
        _count_failure(request, db, row, settings, ip)
        return render(request, "login.html", next=target, user=None, mfa_step=True, mfa_method=row["mfa_method"],
                      error="Code ungültig")
    return _start_session(request, row, target, settings)


@router.post("/logout")
def logout(request: Request, db: Database = Depends(get_db)):
    user = current_user(request)
    if user:
        # Sitzung serverseitig beenden: ein kopiertes Cookie gilt danach nicht mehr (meldet alle Geräte ab)
        db.execute("UPDATE users SET session_gen = session_gen + 1 WHERE username = ?", (user["username"],))
    resp = RedirectResponse("/login", status_code=303)
    resp.delete_cookie(SESSION_COOKIE)
    resp.delete_cookie(MFA_COOKIE)
    return resp


# --------------------------------------------------------------------------
# Übersicht
# --------------------------------------------------------------------------

SERVERS = "host_id NOT IN (SELECT id FROM hosts WHERE role = 'client')"     # Dashboard-Zahlen nur für Server


@router.get("/")
def home(request: Request, user: str = Depends(require_web_user)):
    """Startseite: die Serverliste unter ihrer eigenen Adresse."""
    query = request.url.query
    return RedirectResponse("/servers" + (f"?{query}" if query else ""), status_code=303)


@router.get("/servers", response_class=HTMLResponse)
def dashboard(request: Request, user: str = Depends(require_web_user), db: Database = Depends(get_db),
              settings=Depends(get_settings)):
    now = int(time.time())
    hosts = [h for h in db.list_hosts() if h.get("role") != "client"]     # Clients: eigene Seite /clients
    for h in hosts:
        h["status"] = host_status(h, settings.offline_after)
        h["offline_reasons"] = offline_reasons(h, settings.offline_after) if h["status"] == "offline" else []
        h["issues"] = drift.host_issues(db, h, settings.offline_after, now)
        h["drift_count"] = drift.drift_count(h["issues"])
    from . import gitprojects
    git_behind = gitprojects.behind_count(db)
    for h in hosts:
        h["git_behind"] = git_behind.get(h["id"], 0)
    stats = {
        "total": len(hosts),
        "online": sum(1 for h in hosts if h["status"] == "online"),
        "offline": sum(1 for h in hosts if h["status"] == "offline"),
        "updates": sum(1 for h in hosts if h["update_count"]),
        "security": sum(1 for h in hosts if h["security_count"]),
        "reboot": sum(1 for h in hosts if h["reboot_required"]),
        "vulns": sum(1 for h in hosts if h["vuln_count"]),
        "drift": sum(1 for h in hosts if h["drift_count"]),
        "health_hosts": sum(1 for h in hosts if h["health_crit"] or h["health_warn"]),
        "patch_overdue": db.one("SELECT COUNT(DISTINCT host_id) AS n FROM host_health WHERE kind = 'patch' "
                                "AND " + SERVERS)["n"],
        "eol_soon": db.one("SELECT COUNT(DISTINCT host_id) AS n FROM host_health WHERE kind = 'eol' AND " + SERVERS)["n"],
        "vm_backup": db.one("SELECT COUNT(*) AS n FROM vm_backup_alerts")["n"],
        "pve_checked": bool(db.one("SELECT 1 AS x FROM pve_health LIMIT 1")),
        "pve_problems": pvemon.problem_count(db),
        "maintenance": sum(1 for h in hosts if (h.get("maintenance_until") or 0) > now),
        "health_crit": sum(h["health_crit"] or 0 for h in hosts),
        "health_warn": sum(h["health_warn"] or 0 for h in hosts),
        "pending_jobs": db.one("SELECT COUNT(*) AS n FROM jobs WHERE status IN ('pending', 'running') AND "
                               + SERVERS)["n"],
        "below_min": db.one("SELECT COUNT(DISTINCT host_id) AS n FROM min_version_hits WHERE " + SERVERS)["n"],
        "containers": sum(h["container_count"] or 0 for h in hosts),
        "container_problems": sum(h["container_problems"] or 0 for h in hosts),
        "container_updates": sum(h["container_updates"] or 0 for h in hosts),
        "git_behind": sum(git_behind.values()),
        "git_projects": db.one("SELECT COUNT(*) AS n FROM git_projects")["n"],
    }
    from . import clients, vms
    agentless = vms.without_agent(vms.list_vms(db))
    adopted = [v for v in agentless if v["adopted"]]
    stats["adopted"] = len(adopted)
    stats["adopted_down"] = sum(1 for v in adopted if v["down_alert"] or v["ping_alert"])
    setup = None
    if not hosts and (current_user(request) or {}).get("role") == "admin":
        from . import setupwizard
        setup = setupwizard.banner(db, settings, user)
    return render(request, "dashboard.html", hosts=hosts, stats=stats, setup=setup, agentless=agentless, adopted=adopted,
                  client_stats=clients.stats(db, settings.offline_after),
                  pending=db.list_pending())


# Massenaktion: Aktionen zum Anklicken (Symbol, Text, Erklärung, passende Auswahl der Maschinen)
BULK_ACTIONS = {
    "sec_upgrade": ("🛡️", "Sicherheitsupdates installieren", "Nur Updates, die Lücken schließen – empfohlen.", "security"),
    "upgrade": ("⬆️", "Alle Updates installieren", "Wie apt upgrade, ohne neue Abhängigkeiten.", "updates"),
    "reboot": ("🔁", "Neu starten", "Z. B. nach Kernel-Updates.", "reboot"),
    "install": ("📦", "Pakete installieren", "Aus dem Paketkatalog auswählen.", "all"),
    "remove": ("🗑️", "Pakete entfernen", "Paketnamen angeben.", "all"),
    "agent_update": ("🤖", "Agent aktualisieren", "Auf die neueste signierte Version.", "agent_outdated"),
    "held_upgrade": ("⏳", "Zurückgestellte Updates installieren", "Von Ubuntu gestaffelte und zurückgehaltene Updates "
                     "(vollständiges Upgrade, kann Pakete hinzufügen oder entfernen).", "held"),
}
# weitere Aktionen: Schlüssel -> (Job-Typ, Parameter, Beschriftung)
BULK_MORE = {"refresh": ("refresh", {}, JOB_TYPES["refresh"]), "full_upgrade": ("full_upgrade", {}, JOB_TYPES["full_upgrade"]),
             "update_cache": ("update_cache", {}, JOB_TYPES["update_cache"]),
             "kernel_cleanup": ("autoremove", {"old_kernels": True}, "Alte Kernel entfernen"),
             "autoremove": ("autoremove", {}, JOB_TYPES["autoremove"]),
             "image_prune": ("image_prune", {}, JOB_TYPES["image_prune"])}



def _bulk_type(key: str) -> tuple[str, dict]:
    """Auswahl im Panel -> (Job-Typ, feste Parameter)."""
    if key == "sec_upgrade":
        return "upgrade", {"security_only": True}
    if key == "held_upgrade":             # dist-upgrade nimmt zurückgehaltene mit, include_phased die gestaffelten
        return "full_upgrade", {"include_phased": True}
    if key in BULK_MORE:
        return BULK_MORE[key][0], dict(BULK_MORE[key][1])
    return key, {}


def _has_docker(db: Database, host: dict) -> bool:
    from .api import has_docker
    return has_docker(db, host)
BULK_TARGETS = {"security": "mit Sicherheitsupdates", "updates": "mit Updates", "reboot": "mit ausstehendem Neustart",
                "held": "mit zurückgestellten Updates", "agent_outdated": "mit veraltetem Agent", "profile": "mit Profil …", "all": "alle"}


def _bulk_selection(request: Request, db: Database, user: str, target: str, type: str, profile: str, role: str):
    """Maschinen einer Massenaktion: (bekommen den Job, gesperrt, anderes Betriebssystem)."""
    from .api import job_fits_host
    from .scheduling import update_lock_reason
    if target == "profile" and not profile:
        raise ValueError("Bitte ein Profil wählen")
    hosts = select_hosts(db, target, profile or None, signing.releases(request.app.state.settings), role)
    hosts = allowed_hosts(db, user, hosts)
    locked = [h for h in hosts if update_lock_reason(h, type)]
    other_os = [h for h in hosts if not update_lock_reason(h, type) and not job_fits_host(h, type)]
    from .api import DOCKER_TYPES
    if type in DOCKER_TYPES:              # Docker-Jobs nur an Maschinen mit Docker/Podman
        other_os += [h for h in hosts if not update_lock_reason(h, type) and job_fits_host(h, type)
                     and not _has_docker(db, h)]
    return [h for h in hosts if h not in locked and h not in other_os], locked, other_os


@router.get("/bulk/preview")
def bulk_preview(request: Request, target: str = "security", type: str = "upgrade", profile: str = "",
                 role: str = "", user: str = Depends(web_role("operator")), db: Database = Depends(get_db)):
    """Vorschau für das Panel „Massenaktion“: welche Maschinen den Job bekommen würden."""
    type, _ = _bulk_type(type)
    if type not in JOB_TYPES:
        return {"count": 0, "text": i18n.t("Bitte eine Aktion wählen"), "button": i18n.t("Jobs anlegen")}
    try:
        hosts, locked, other_os = _bulk_selection(request, db, user, target, type, profile, role)
    except ValueError as e:
        return {"count": 0, "text": i18n.t(str(e)), "button": i18n.t("Jobs anlegen")}
    names = sorted(h["hostname"] for h in hosts)
    if names:
        shown = ", ".join(names[:8]) + (f" … (+{len(names) - 8})" if len(names) > 8 else "")
        text = i18n.t(f"Betrifft {pl_count(len(names), 'Maschine|Maschinen')}: {shown}")
    else:
        text = i18n.t("Keine passende Maschine – es würde kein Job angelegt.")
    notes = ([i18n.t(f"{len(locked)} mit Update-Sperre ausgelassen")] if locked else []) + \
        ([i18n.t(f"{len(other_os)} ohne passendes System ausgelassen (anderes Betriebssystem bzw. ohne Docker)")]
         if other_os else [])
    return {"count": len(names), "text": text, "notes": notes,
            "button": i18n.t(f"{pl_count(len(names), 'Job|Jobs')} anlegen") if names else i18n.t("Jobs anlegen")}


@router.post("/bulk")
def bulk_job(request: Request, target: str = Form(...), type: str = Form(...), profile: str = Form(""),
             packages: str = Form(""), pkg_pick: list[str] = Form([]), security_only: str = Form(""),
             immediate: str = Form(""), role: str = Form(""), back: str = Form("/"),
             user: str = Depends(web_role("operator")), db: Database = Depends(get_db)):
    back = back if back in ("/", "/servers", "/clients", "/jobs") else "/jobs"
    if back == "/jobs":
        back = "/jobs#dlg-bulk"
    type, fixed = _bulk_type(type)
    if fixed.get("security_only"):
        security_only = "1"
    if type == "install":                 # installiert wird nur, was im Katalog ausgewählt wurde
        packages = " ".join(pkg_pick)
    try:
        if type not in JOB_TYPES:
            raise ValueError("Bitte eine Aktion wählen")
        params = validate_job(type, {"packages": packages, "security_only": bool(security_only), **fixed}, db)
        hosts, locked, other_os = _bulk_selection(request, db, user, target, type, profile, role)
    except ValueError as e:
        return redirect(back, err=str(e))
    if not hosts:
        return redirect(back, err="Keine passende Maschine – es wurde kein Job angelegt.")
    for h in hosts:
        db.create_job(h["id"], type, params, created_by=user, immediate=bool(immediate))
    db.audit(user, "job.bulk", f"{type} auf {pl_count(len(hosts), 'Host|Hosts')}, Auswahl {target}")
    label = "Alte Kernel entfernen" if params.get("old_kernels") else \
        "Zurückgestellte Updates installieren" if type == "full_upgrade" and params.get("include_phased") else JOB_TYPES[type]
    return redirect("/jobs", msg=f"{pl_count(len(hosts), 'Job|Jobs')} angelegt: {label}"
                    + ((" – 1 gesperrter Host ausgelassen" if len(locked) == 1 else f" – {len(locked)} gesperrte Hosts ausgelassen") if locked else "")
                    + (f" – {pl_count(len(other_os), 'Host|Hosts')} ohne passendes System ausgelassen" if other_os else ""))


@router.get("/jobs/package-update", response_class=HTMLResponse)
def package_update_page(request: Request, packages: str = "", role: str = "", security_only: str = "",
                        user: str = Depends(require_web_user), db: Database = Depends(get_db)):
    from .api import PackageUpdateRequest, _package_update_plan
    from . import pkgupdate
    preview = None
    if packages.strip():
        try:
            preview = pkgupdate.preview(_package_update_plan(db, user, PackageUpdateRequest(
                packages=packages, role=role, security_only=bool(security_only))))
        except ValueError as e:
            return redirect("/jobs/package-update", err=str(e))
    return render(request, "pkgupdate.html", packages=packages, role=role, security_only=bool(security_only),
                  preview=preview, ROLE_FILTERS=ROLE_FILTERS)


@router.post("/jobs/package-update")
def package_update_run(packages: str = Form(...), role: str = Form(""), security_only: str = Form(""),
                       immediate: str = Form(""), user: str = Depends(web_role("operator")),
                       db: Database = Depends(get_db)):
    from .api import PackageUpdateRequest, _package_update_plan
    from . import pkgupdate
    try:
        items = _package_update_plan(db, user, PackageUpdateRequest(packages=packages, role=role,
                                                                    security_only=bool(security_only)))
    except ValueError as e:
        return redirect("/jobs/package-update", err=str(e))
    res = pkgupdate.create_jobs(db, user, items, bool(immediate))
    db.audit(user, "job.package_update", f"{packages.strip()[:200]}: {pl_count(len(res['hosts']), 'Host|Hosts')}")
    return redirect("/jobs", msg=f"{pl_count(len(res['job_ids']), 'Update-Job|Update-Jobs')} für {packages.strip()[:80]} angelegt"
                    + ((" – 1 gesperrter Host ausgelassen" if len(res['skipped_locked']) == 1 else f" – {len(res['skipped_locked'])} gesperrte Hosts ausgelassen") if res["skipped_locked"] else ""))


# --------------------------------------------------------------------------
# Hosts
# --------------------------------------------------------------------------

_SAFE_NAME = re.compile(r"^[\w .()+&,-]{1,80}$")


_VENDOR_RE = re.compile(r"[a-z0-9-]{2,30}\.[a-z0-9-]{3,40}")
_BUNDLE_RE = re.compile(r"[a-z0-9-]{2,30}\.[a-z0-9-]{3,40}(\.[a-z0-9_-]{1,60}){0,4}")

# Hintergrunddienste (LaunchDaemons/-Agents), Helfer (PrivilegedHelperTools) und Anmelde-Plugins
# (SecurityAgentPlugins) eines Herstellers: erst abmelden, dann löschen – sonst laufen sie bis zum Neustart weiter
# bzw. bleiben als Reste liegen (TeamViewer). Ein Anmelde-Plugin wird nur gelöscht, wenn es danach nicht mehr in der
# Anmeldung (authorizationdb system.login.console) eingetragen ist – ein fehlendes, aber eingetragenes Plugin
# würde die Anmeldung am Mac stören. Systemerweiterungen nur melden (lassen sich nur in den Einstellungen entfernen).
# Ohne #-Kommentare: zsh im Terminal kennt sie beim Einfügen nicht.
MAC_SERVICES = r"""V=@PREFIX@
echo "Dienste, Helfer und Anmelde-Plugins von $V …"
for d in /Library/LaunchDaemons /Library/LaunchAgents "$HOME/Library/LaunchAgents"; do
  find "$d" -maxdepth 1 -iname "$V.*.plist" 2>/dev/null | while IFS= read -r f; do
    case "$d" in
      /Library/LaunchDaemons) sudo launchctl bootout system "$f" 2>/dev/null; sudo rm -f "$f" ;;
      /Library/LaunchAgents) launchctl bootout gui/$(id -u) "$f" 2>/dev/null; sudo rm -f "$f" ;;
      *) launchctl bootout gui/$(id -u) "$f" 2>/dev/null; rm -f "$f" ;;
    esac
    echo "  Dienst entfernt: $(basename "$f" .plist)"
  done
done
find /Library/PrivilegedHelperTools -maxdepth 1 -iname "$V.*" 2>/dev/null | while IFS= read -r f; do
  sudo rm -f "$f"; echo "  Helfer entfernt: $(basename "$f")"
done
find /Library/Security/SecurityAgentPlugins -maxdepth 1 -name '*.bundle' 2>/dev/null | while IFS= read -r b; do
  id=$(defaults read "$b/Contents/Info" CFBundleIdentifier 2>/dev/null | tr '[:upper:]' '[:lower:]')
  case "$id" in "$V"|"$V".*) ;; *) continue ;; esac
  n=$(basename "$b" .bundle); t=$(mktemp)
  security authorizationdb read system.login.console > "$t" 2>/dev/null
  if grep -q "<string>$n:" "$t"; then
    i=$(( $(/usr/libexec/PlistBuddy -c 'Print :mechanisms' "$t" | grep -c '^    ') - 1 ))
    while [ "$i" -ge 0 ]; do
      case "$(/usr/libexec/PlistBuddy -c "Print :mechanisms:$i" "$t")" in "$n":*) /usr/libexec/PlistBuddy -c "Delete :mechanisms:$i" "$t" ;; esac
      i=$((i - 1))
    done
    sudo security authorizationdb write system.login.console < "$t" >/dev/null 2>&1
  fi
  if security authorizationdb read system.login.console 2>/dev/null | grep -q "<string>$n:"; then
    echo "  ACHTUNG: $n steht noch in der Anmeldung – Plugin bleibt (ohne würde die Anmeldung gestört)"
  else
    sudo rm -rf "$b"; echo "  Anmelde-Plugin entfernt: $n"
  fi
  rm -f "$t"
done
systemextensionsctl list 2>/dev/null | grep -i "$V" && echo "  Systemerweiterung(en) von $V: in den Systemeinstellungen entfernen (Allgemein → Anmeldeobjekte & Erweiterungen)"
true"""


def mac_services(prefix: str) -> str:
    """Befehl: Dienste, Helfer und Anmelde-Plugins mit dieser Kennung (Hersteller „com.teamviewer“ oder ein Programm
    „com.google.chrome“) abmelden und löschen. Nie Apples eigene; ungültige Kennung -> ''."""
    prefix = str(prefix or "").lower()
    if not _BUNDLE_RE.fullmatch(prefix) or prefix.startswith("com.apple"):
        return ""
    return MAC_SERVICES.replace("@PREFIX@", prefix)


def mac_service_prefix(bundle_id: str, others: list | None = None) -> str:
    """Hersteller-Kennung (zwei Teile) – oder die volle Bundle-ID, wenn noch andere Programme dieses Herstellers
    installiert sind (deren Dienste bleiben dann)."""
    bid = str(bundle_id or "").lower()
    if not _BUNDLE_RE.fullmatch(bid) or bid.startswith("com.apple"):
        return ""
    vendor = ".".join(bid.split(".")[:2])
    shared = any(str((o or {}).get("bundle_id") or "").lower().startswith(vendor + ".")
                 and str((o or {}).get("bundle_id") or "").lower() != bid for o in others or [])
    return bid if shared else vendor


def mac_uninstall(p: dict, others: list | None = None) -> str:
    """Befehl zum Entfernen eines Mac-Programms samt typischer Reste unter ~/Library (als angemeldeter Benutzer im
    Terminal; sudo nur für die App selbst). Liegt die App in einem eigenen Ordner des Herstellers
    (/Applications/JDownloader 2.0/…), wird der ganze Ordner entfernt – samt Deinstallationshelfer. Vorher werden
    Hintergrunddienste, Helfer und Anmelde-Plugins des Herstellers abgemeldet und gelöscht (``mac_services``); sind
    noch andere Programme dieses Herstellers installiert (``others``), nur die des Programms selbst."""
    import shlex
    path = str(p.get("path") or "")
    if not path.endswith(".app") or not path.startswith(("/Applications/", "/Users/", "/Library/Application Support/")) \
            or "/../" in path:
        return ""
    parent = path.rsplit("/", 1)[0]
    if re.fullmatch(r"/Users/[^/]+/Library/Application Support/[^/]+", parent):
        lines = [f"rm -rf {shlex.quote(parent)}"]          # eigener Herstellerordner im Benutzerverzeichnis: ganz weg
    else:
        target = parent if re.fullmatch(r"/Applications/[^/]+|/Users/[^/]+/Applications/[^/]+", parent) else path
        lines = [f"sudo rm -rf {shlex.quote(target)}"]
    home = []
    bid = str(p.get("bundle_id") or "")
    if re.fullmatch(r"[A-Za-z0-9.-]{3,200}", bid):
        home += [f"Library/Preferences/{bid}.plist", f"Library/Caches/{bid}", f"Library/HTTPStorages/{bid}",
                 f"Library/Saved Application State/{bid}.savedState", f"Library/WebKit/{bid}",
                 f"Library/Containers/{bid}", f"Library/Application Scripts/{bid}"]
    name = str(p.get("name") or "")
    if _SAFE_NAME.match(name):
        home += [f"Library/Application Support/{name}", f"Library/Logs/{name}"]
    if home:
        lines.append("rm -rf " + " ".join(f'"$HOME/{h}"' for h in home))
    services = mac_services(mac_service_prefix(bid, others))
    return "\n".join(([services] if services else []) + lines)


def open_cmd(path: str) -> str:
    """Deinstallationsprogramm eines Herstellers starten statt löschen – es räumt Dienste, Treiber und Plugins mit ab."""
    import shlex
    path = str(path or "")
    return f"open {shlex.quote(path)}" if path.endswith(".app") and path.startswith("/") and "/../" not in path else ""


def brew_uninstall(name: str, cask: bool = False) -> str:
    import shlex
    return f"brew uninstall {'--cask ' if cask else ''}{shlex.quote(name)}" if re.fullmatch(r"[\w@.+-]{1,100}", name) else ""


_PKG_ID = re.compile(r"[A-Za-z0-9._-]{3,200}")


def pkg_uninstall(pkgs: list[dict], vendor: str = "") -> str:
    """Installer-Pakete entfernen: je Kennung erst prüfen, ob die Quittung noch da ist (sonst „schon entfernt“ statt
    Fehler), dann die Dateien laut Quittung löschen, leere Ordner des Herstellers aufräumen und die Quittung
    vergessen. Den Ort liest der Befehl selbst aus der Quittung – stimmt also auch, wenn die Liste älter ist."""
    ids = [str(p.get("id") or "") for p in pkgs if isinstance(p, dict)]
    ids = [i for i in ids if _PKG_ID.fullmatch(i)]
    if not ids:
        return ""
    word = re.sub(r"[^a-z0-9]", "", (vendor or (ids[0].split(".") + [""])[1]).lower())
    tidy = (f"  pkgutil --only-dirs --files \"$id\" | grep -i '{word}' | sort -r | "
            f"while IFS= read -r d; do sudo rmdir \"/$base/$d\" 2>/dev/null; done\n") if len(word) >= 4 else ""
    return (f"for id in {' '.join(ids)}; do\n"
            "  info=$(pkgutil --pkg-info \"$id\" 2>/dev/null) || { echo \"$id: keine Quittung mehr – schon entfernt\"; continue; }\n"
            "  base=$(printf '%s\\n' \"$info\" | sed -n 's/^location: *//p')\n"
            "  pkgutil --only-files --files \"$id\" | while IFS= read -r f; do sudo rm -f \"/$base/$f\"; done\n"
            + tidy +
            "  sudo pkgutil --forget \"$id\"\n"
            "done")


def pkg_groups(pkgs: list, apps: list[dict] | None = None) -> list[dict]:
    """Quittungen eines Herstellers (gleiche Kennung bis zum zweiten Punkt, z. B. com.teamviewer) zu einem Eintrag
    zusammenfassen – mit einem Befehl für alle und, wenn vorhanden, dem Deinstallationsprogramm des Herstellers."""
    groups: dict[str, list[dict]] = {}
    for p in pkgs or []:
        if isinstance(p, dict) and _PKG_ID.fullmatch(str(p.get("id") or "")):
            groups.setdefault(".".join(p["id"].split(".")[:2]), []).append(p)
    helper = re.compile(r"uninstall|deinstall", re.I)
    out = []
    for key, items in sorted(groups.items(), key=lambda kv: kv[0].lower()):
        items.sort(key=lambda p: p["id"].lower())
        word = re.sub(r"[^a-z0-9]", "", key.split(".")[-1].lower())
        unin = next((a.get("path") for a in apps or [] if a.get("path") and helper.search(a.get("name") or "")
                     and len(word) >= 4 and word in re.sub(r"[^a-z0-9]", "", ((a.get("name") or "") + (a.get("path") or "")).lower())),
                    "")
        times = [p.get("installed") for p in items if isinstance(p.get("installed"), (int, float))]
        versions = sorted({str(p.get("version") or "") for p in items} - {""})
        out.append({"key": key, "packages": items, "installed": max(times) if times else None,
                    "version": versions[0] if len(versions) == 1 else "", "uninstaller": unin,
                    "open_cmd": open_cmd(unin),
                    "cmd": "\n".join(x for x in (mac_services(key), pkg_uninstall(items, key.split(".")[-1])) if x)})
    return out


def mac_devices(extra: dict) -> dict:
    """Akku, Bluetooth und Drucker eines Macs für die Kachel „Akku & Zubehör“ aufbereiten."""
    from urllib.parse import unquote, urlparse

    def bt_icon(name: str) -> str:
        n = name.lower()
        for keys, icon in ((("airpods", "beats", "headphone", "kopfhörer", "buds"), "headphones"),
                           (("keyboard", "tastatur", "keys"), "keyboard"), (("mouse", "maus", "mx master", "trackpad"), "mouse"),
                           (("watch",), "watch"), (("iphone", "phone", "pixel", "galaxy"), "phone"), (("ipad",), "tablet"),
                           (("speaker", "lautsprecher", "boom", "sonos", "homepod"), "speaker")):
            if any(k in n for k in keys):
                return icon
        return "bluetooth"

    bt = extra.get("bluetooth") or {}
    devices = [{"name": d, "icon": bt_icon(d), "connected": True} for d in bt.get("connected") or []] + \
              [{"name": d, "icon": bt_icon(d), "connected": False} for d in bt.get("paired") or []]
    printers = []
    for p in extra.get("printers") or []:
        uri = str(p.get("uri") or "")
        u = urlparse(uri)
        scheme = u.scheme.lower()
        addr = ""
        if scheme in ("ippusb", "usb"):
            via = "USB"
        elif scheme == "dnssd":
            via = "Bonjour"                       # im Netz automatisch gefunden
        elif scheme in ("ipp", "ipps", "http", "https", "socket", "lpd", "smb"):
            via, addr = "Netzwerk", u.hostname or ""
        else:
            via = scheme or "?"
        # „HP_OfficeJet_Pro_7740_series__A1B2C3__20260101120000“ -> „HP OfficeJet Pro 7740 series“
        name = re.sub(r"(__[0-9A-Fa-f]{6}_*)(_\d{8,})?$", "", str(p.get("name") or "")).replace("_", " ").strip()
        if scheme == "dnssd" and u.netloc:
            name = unquote(u.netloc).split("._", 1)[0] or name
        printers.append({"name": re.sub(r"\s*\[[0-9A-Fa-f]{6}\]$", "", name) or p.get("name"), "queue": p.get("name"),
                         "via": via, "addr": addr, "uri": uri, "default": bool(p.get("default"))})
    return {"battery": extra.get("battery"), "bt_on": bt.get("on"), "bt_devices": devices, "printers": printers}


def _split_uninstallers(apps: list[dict], helper) -> tuple[list[dict], list[str]]:
    """Deinstallationshelfer nur ausblenden, wenn das Programm selbst da ist (gleicher Ordner oder passender Name:
    „Uninstall JDownloader“ ↔ „JDownloader2“). Sonst steht es unter seinem Namen ohne „Uninstall“ in der Liste –
    mit Hinweis, dass nur das Deinstallationsprogramm gefunden wurde. Reihenfolge (Sortierung) bleibt."""
    def norm(name: str) -> str:
        return re.sub(r"[^a-z0-9]", "", (name or "").lower())

    programs = [p for p in apps if not helper.search(p["name"] or "")]
    out, hidden = [], []
    for p in apps:
        name = p["name"] or ""
        if not helper.search(name):
            out.append(p)
            continue
        base = re.sub(r"^(uninstall|deinstall)(ieren)?\s*|\s*(uninstaller|deinstallieren)$", "", name, flags=re.I).strip()
        path = p.get("path") or ""
        folder = path.rsplit("/", 1)[0] + "/" if "/" in path else ""
        same_folder = folder not in ("", "/Applications/", "/System/Applications/")
        nb = norm(base)
        has = any((same_folder and (q.get("path") or "").startswith(folder))
                  or (nb and norm(q["name"]) and (norm(q["name"]).startswith(nb) or nb.startswith(norm(q["name"]))))
                  for q in programs)
        if has:
            hidden.append(name)
        else:
            out.append(dict(p, name=base or name, only_uninstaller=True))
    return out, hidden


def host_nics(host: dict) -> list[dict]:
    """Netzwerkkarten für die Übersicht: je Karte MAC, IPv4 und IPv6 (globale zuerst), ohne lo/Container-Brücken."""
    facts = host.get("facts") or {}
    out = []
    ifaces = (facts.get("net") or {}).get("interfaces") or []
    if ifaces:
        for i in ifaces:
            name = i.get("name") or ""
            if name == "lo" or name.startswith(("veth", "docker", "br-", "cni", "flannel", "virbr")):
                continue
            addrs = i.get("addresses") or []
            v4 = [a for a in addrs if a.get("family") == "inet" and a.get("address")]
            v6 = [a for a in addrs if a.get("family") == "inet6" and a.get("address")]
            if not (v4 or v6) and not i.get("physical"):
                continue
            out.append({"name": name, "mac": i.get("mac") or "",
                        "v4": [f"{a['address']}/{a['prefix']}" if a.get("prefix") is not None else a["address"]
                               for a in v4],
                        "v6": [a["address"] for a in v6 if a.get("scope") == "global"],
                        "v6_link": [a["address"] for a in v6 if a.get("scope") != "global"]})
        return out
    by_name: dict[str, dict] = {}
    for n in facts.get("network") or []:          # ältere Agents: flache Liste
        if n.get("iface") == "lo":
            continue
        e = by_name.setdefault(n.get("iface") or "?", {"name": n.get("iface") or "?", "mac": n.get("mac") or "",
                                                        "v4": [], "v6": [], "v6_link": []})
        addr = n.get("address") or ""
        if n.get("family") == "inet6":
            (e["v6_link"] if addr.lower().startswith("fe80") else e["v6"]).append(addr)
        elif addr:
            e["v4"].append(addr)
    return list(by_name.values())


SSH_ADDRESS_RE = re.compile(r"[A-Za-z0-9:][A-Za-z0-9.:-]{0,252}\Z")
SSH_USER_RE = re.compile(r"[A-Za-z0-9_][A-Za-z0-9._@-]{0,63}\$?\Z")


def ssh_access(db: Database, host: dict) -> dict | None:
    """Daten für den SSH-Zugriffslink: Adresse, Port und sinnvolle Benutzer (Plan-Benutzer zuerst)."""
    address = host.get("primary_ip") or host.get("fqdn") or ""
    # alles hier meldet der Agent, und der Befehl ist zum Kopieren ins eigene Terminal gedacht: keine Shell-Zeichen
    if not SSH_ADDRESS_RE.match(address):
        return None
    sshd = ((host.get("facts") or {}).get("hardening") or {}).get("sshd") or {}
    try:
        port = int(str(sshd.get("port") or "22").split()[0])
    except ValueError:
        port = 22
    users = [r["name"] for r in db.query("SELECT name FROM host_users WHERE host_id = ? AND login = 1 AND system = 0 "
                                          "ORDER BY admin DESC, uid", (host["id"],))]
    plan = db.one("SELECT plan_json FROM host_plans WHERE host_id = ? ORDER BY id DESC LIMIT 1", (host["id"],))
    if plan:
        import json as _json
        first = [u.get("name") for u in (_json.loads(plan["plan_json"]).get("users") or []) if u.get("name")]
        users = list(dict.fromkeys(first + users))
    users = [u for u in users if SSH_USER_RE.match(u)]
    return {"address": address, "port": port, "users": users or ["root"]}


def _host(db: Database, host_id: str) -> dict:
    host = db.get_host(host_id)
    if not host:
        raise HTTPException(status_code=404, detail="Host nicht gefunden")
    return host


REFRESH_SHOWN = 600          # so lange steht das Ergebnis eines Jobs neben seinem Knopf (Inventar, Updates, Agent)
BUTTON_JOBS = {"refresh": ("refresh",), "upgrade": ("upgrade", "full_upgrade"), "agent_update": ("agent_update",)}


def _button_job(db: Database, host_id: str, kind: str = "refresh") -> dict | None:
    """Letzter Job einer Knopf-Aktion (Inventar aktualisieren, Updates installieren, Agent aktualisieren) für die
    Anzeige am Knopf: läuft noch bzw. wartet (``busy``, mit ``held_until`` wie in der Jobliste) oder ist vor
    höchstens REFRESH_SHOWN Sekunden fertig geworden – sonst None."""
    types = BUTTON_JOBS[kind]
    j = db.one(f"SELECT id, host_id, type, status, immediate, params_json, created_at, finished_at FROM jobs "
               f"WHERE host_id = ? AND type IN ({', '.join('?' * len(types))}) "
               f"AND status <> 'draft' AND created_at >= ? ORDER BY id DESC LIMIT 1",
               (host_id, *types, int(time.time()) - 86400))
    if not j:
        return None
    j = dict(j, busy=j["status"] in ("pending", "running", "retry"))
    if not j["busy"] and (j["finished_at"] or 0) < time.time() - REFRESH_SHOWN:
        return None
    if j["status"] == "pending":
        from .scheduling import annotate_jobs
        annotate_jobs(db, [j])
    return j


def _refresh_job(db: Database, host_id: str) -> dict | None:
    return _button_job(db, host_id, "refresh")


@router.get("/hosts/{host_id}", response_class=HTMLResponse)
def host_detail(request: Request, host_id: str, tab: str = "overview", q: str = "",
                user: str = Depends(require_web_user), db: Database = Depends(get_db),
                settings=Depends(get_settings)):
    host = _host(db, host_id)
    host["status"] = host_status(host, settings.offline_after)
    host["offline_reasons"] = offline_reasons(host, settings.offline_after) if host["status"] == "offline" else []
    from .netinfo import summary as net_summary
    ctx: dict = {"host": host, "tab": tab, "q": q, "profiles": db.list_profiles(),
                 "net_summary": net_summary(host.get("facts"))}
    from .permissions import may_operate
    me = current_user(request) or {}
    if not may_operate(db, me.get("username", ""), host_id):
        # Host liegt außerhalb der Gruppen des Benutzers: nur ansehen, keine Knöpfe zum Steuern
        ctx["can"] = lambda required: has_role(me.get("role"), required) and required == "viewer"
        ctx["readonly_note"] = "Dieser Host gehört zu keiner deiner Gruppen – du kannst ihn ansehen, aber nicht steuern."
    elif host.get("pve_node"):
        # Proxmox-Node: nie Updates, Neustarts oder Änderungen – nur ansehen (Inventar, Agent-Update von Hand)
        ctx["can"] = lambda required: has_role(me.get("role"), required) and required == "viewer"
        ctx["pve_protected"] = True
        ctx["may_refresh"] = has_role(me.get("role"), "operator")
    # Team, Ansprechpartner, Tags, Gruppen: reine Verwaltungsdaten – auch bei Proxmox-Nodes änderbar
    may = may_operate(db, me.get("username", ""), host_id)
    ctx["can_assign"] = may and has_role(me.get("role"), "operator")
    ctx["may_group"] = may and has_role(me.get("role"), "admin")
    ctx["has_profile"] = host.get("os_id") not in ("windows", "macos", "ios", "ipados")
    if tab == "overview" or host.get("os_id") in ("ios", "ipados"):
        from . import teams
        ctx["all_teams"] = teams.list_teams(db)
        ctx["owner_team"] = teams.team_for_host(db, host_id)
        ctx["owner_contact"], ctx["contact_from_team"] = teams.contact_of(host.get("contact"), ctx["owner_team"])
    ctx["setup"] = drift.setup_phase(db, host_id)
    all_issues = drift.host_issues(db, host, settings.offline_after, int(time.time()), include_acked=True)
    ctx["issues"] = [i for i in all_issues if not i.get("acked")]
    ctx["acked_issues"] = [i for i in all_issues if i.get("acked")]
    from .groups import groups_of_host
    ctx["host_groups"] = groups_of_host(db, host_id) if tab == "overview" else []
    ctx["all_groups"] = [dict(g, fixed=host["hostname"] in (g["rules"].get("hosts") or [])
                              or host_id in (g["rules"].get("hosts") or [])) for g in list_groups(db)] \
        if tab == "overview" else []
    ctx["agent_release"] = signing.agent_release(settings)
    ctx["refresh_job"] = _refresh_job(db, host_id)
    ctx["upgrade_job"] = _button_job(db, host_id, "upgrade")
    ctx["agent_job"] = _button_job(db, host_id, "agent_update")
    from .vms import vm_for_host
    ctx["vm"] = vm_for_host(db, host_id)
    ctx["agent_state"] = signing.update_state(host, ctx["agent_release"])
    ctx["updates"] = db.query("SELECT * FROM updates WHERE host_id = ? ORDER BY security DESC, name", (host_id,))
    from .scheduling import annotate_jobs
    ctx["jobs"] = annotate_jobs(db, db.list_jobs(host_id, 50))
    ctx["containers"] = db.query("SELECT * FROM containers WHERE host_id = ? ORDER BY compose_project, name",
                                 (host_id,))
    if tab == "perf":                                       # Verläufe: Grenzwerte als Linien im Diagramm
        from . import health
        hc = health.config(db)
        ctx["trends_limits"] = {"mem": hc.get("mem_warn"), "disk": hc.get("disk_warn"), "disk_crit": hc.get("disk_crit")}
    if host.get("os_id") in ("ios", "ipados"):             # iPhone/iPad (Gerätemodus der App): nur Eckdaten
        from . import health, mobile
        ctx["os_state"] = mobile.version_state(db, host.get("os_version"))
        ctx["health_issues"] = health.host_issues(db, host_id)
        ctx["has_push"] = bool(mobile.push_target(db, host_id))
        return render(request, "host_mobile.html", **ctx)
    if host.get("os_id") in ("windows", "macos"):          # eigene, schlankere Seiten für Windows und macOS
        ctx["tab"] = tab if tab in ("overview", "security", "updates", "software", "network", "services", "accounts",
                                    "changes", "jobs", "perf", "autostart", "privacy") else "overview"
        ctx["packages"] = db.query("SELECT name, arch, version, source, path, bundle_id, size FROM packages WHERE host_id = ? "
                                   "AND name LIKE ? ORDER BY name COLLATE NOCASE", (host_id, f"%{q}%"))
        if host.get("os_id") == "macos":
            ctx["mac_uninstall"] = lambda p, _all=ctx["packages"]: mac_uninstall(p, _all)
            ctx["brew_uninstall"], ctx["open_cmd"] = brew_uninstall, open_cmd
            ctx["mac_pkg_groups"] = pkg_groups(((((host.get("facts") or {}).get("macos") or {}).get("extra") or {})
                                                .get("installer_packages")), ctx["packages"])
            # Anmelde-/Hintergrundobjekte: aktiv zuerst, dann ausgeschaltet, dann nicht erlaubt – je Gruppe nach Name
            bg = (((host.get("facts") or {}).get("macos") or {}).get("extra") or {}).get("background_items") or []
            ctx["mac_bg_items"] = sorted((b for b in bg if isinstance(b, dict)), key=lambda b: (
                0 if b.get("enabled") and b.get("allowed") else 2 if not b.get("allowed") else 1,
                str(b.get("name") or "").lower()))
            ctx["mac_dev"] = mac_devices(((host.get("facts") or {}).get("macos") or {}).get("extra") or {})
            # Herkunft laut system_profiler (obtained_from): Apple-Systemprogramme getrennt von nachträglich
            # installierten (App Store, identifizierte Entwickler, unbekannt)
            # Deinstallationshelfer („Uninstall JDownloader“, „… Uninstaller“) gehören zum Programm – ausblenden;
            # interne Kennungen ohne eigenen Programmnamen (com.apple.ctcategories, group.is.workflow – Helfer in
            # Datencontainern, meldet der Agent ab 0.2.3-mac nicht mehr) ebenso
            helper = re.compile(r"^(uninstall|deinstall)\b|(uninstaller|deinstallieren)$", re.I)
            internal = re.compile(r"^(com\.apple\.|group\.)[\w.-]+$")
            # selbst gebaut (Xcode): Agent meldet source „development“ (Build-Ordner oder Entwicklungs-Signatur);
            # ältere Agents: am Pfad bzw. am Testläufer-Namen erkennen
            dev_path = re.compile(r"/Library/Developer/Xcode/(DerivedData|Archives)/|/Build/Products/")
            def is_dev(p):
                return (p["source"] or "") == "development" or bool(dev_path.search(p["path"] or "")) \
                    or bool(re.search(r"Tests-Runner$", p["name"] or ""))
            ctx["mac_dev_apps"] = [p for p in ctx["packages"] if is_dev(p)]
            user_apps = [p for p in ctx["packages"] if (p["source"] or "") != "apple" and not is_dev(p)
                         and not internal.match(p["name"] or "")]
            order = {"mac_app_store": 0, "identified_developer": 1, "unknown": 2}
            sort = request.query_params.get("sort", "")
            if sort in ("origin", "-origin"):
                user_apps.sort(key=lambda p: (order.get(p["source"] or "unknown", 3), (p["name"] or "").lower()),
                               reverse=sort == "-origin")
            elif sort in ("size", "-size"):                   # „size“ = größte zuerst, unbekannte ans Ende
                user_apps.sort(key=lambda p: (p["size"] is None, -(p["size"] or 0) if sort == "size" else (p["size"] or 0)))
            elif sort == "-name":
                user_apps.reverse()
            ctx["sort"] = sort
            ctx["mac_user_apps"], ctx["mac_uninstallers"] = _split_uninstallers(user_apps, helper)
            brew = ((host.get("facts") or {}).get("macos") or {}).get("extra", {}).get("homebrew") or {}
            tokens = [c.get("name") for c in brew.get("casks") or [] if isinstance(c, dict) and c.get("name")]
            ctx["cask_latest"] = {r["token"]: r["version"] for r in db.query(
                "SELECT token, version FROM cask_catalog WHERE token IN (%s)" % ",".join("?" * len(tokens)),
                tuple(tokens))} if tokens else {}
            ctx["mac_apple_apps"] = [p for p in ctx["packages"] if (p["source"] or "") == "apple" and not is_dev(p)]
        ctx["services"] = db.query("SELECT * FROM services WHERE host_id = ? ORDER BY name COLLATE NOCASE", (host_id,))
        ctx["users"] = db.query("SELECT * FROM host_users WHERE host_id = ? ORDER BY admin DESC, name", (host_id,))
        ctx["ips"] = db.query("SELECT * FROM ip_addresses WHERE host_id = ? ORDER BY iface, family", (host_id,))
        ctx["events"] = db.query("SELECT * FROM package_events WHERE host_id = ? ORDER BY id DESC LIMIT 500",
                                 (host_id,)) if ctx["tab"] == "changes" else []
        ctx["plan_row"] = db.plan_for_host(host_id)
        if ctx["tab"] == "security":
            from .seclog import entries
            ctx["seclog"] = entries(db, host_id, limit=50)
        if ctx["tab"] == "security" and host.get("last_report"):
            from . import baseline, fixes
            ctx["baseline_result"] = fixes.annotate(db, host, baseline.evaluate(db, host))
            ctx["vuln_hits"] = db.query(
                "SELECT v.*, a.summary, a.severity, a.cves, a.url FROM vuln_hits v JOIN vuln_advisories a "
                "ON a.id = v.advisory_id WHERE v.host_id = ? ORDER BY a.severity = 'critical' DESC, v.package",
                (host_id,))
        if ctx["tab"] == "network":
            ctx["ports"] = db.query("SELECT * FROM listening_ports WHERE host_id = ? ORDER BY loopback, port, proto",
                                    (host_id,))
        from .appupdates import outdated
        ctx["apps"] = outdated(db, host_id)
        from .db import MAC_JOB_TYPES, WINDOWS_JOB_TYPES
        ctx["WIN_JOBS"], ctx["MAC_JOBS"] = WINDOWS_JOB_TYPES, MAC_JOB_TYPES
        ctx["agent_release"] = signing.release_for(settings, host)
        ctx["agent_state"] = signing.update_state(host, ctx["agent_release"])
        return render(request, "host_macos.html" if host.get("os_id") == "macos" else "host_windows.html", **ctx)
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
    if tab == "accounts" and ctx["can_assign"] and not host.get("pve_node"):
        from . import accountops
        ctx["account_elsewhere"] = accountops.elsewhere(db, me.get("username", ""), host_id,
                                                        [u["name"] for u in ctx["accounts"] if not u["system"]])
    if tab == "health":
        from . import forecast, health
        ctx["forecasts"] = forecast.for_host(db, host_id)
        ctx["health_issues"] = health.host_issues(db, host_id, include_ignored=True)
        ctx["health_cfg"] = health.config(db)
        ctx["now_ts"] = int(time.time())
    if tab == "overview":
        ctx["nics"] = host_nics(host)
        ctx["ssh"] = ssh_access(db, host)
    if tab in ("overview", "baseline") and host.get("last_report"):
        from . import baseline, fixes
        ctx["baseline_result"] = fixes.annotate(db, host, baseline.evaluate(db, host))
    if tab in ("overview", "network"):
        plan_row = db.plan_for_host(host_id)
        ctx["time_wanted"] = hostplan.desired_time(db.get_profile(host.get("profile") or ""),
                                                   plan_row["plan"] if plan_row else None)
        ctx["dns_plan"] = (plan_row["plan"].get("network") if plan_row else None)
        ctx["extra_nics"] = (plan_row["plan"].get("extra_nics") or []) if plan_row else []
    if tab == "files":
        ctx["files"] = db.query("SELECT * FROM host_files WHERE host_id = ? ORDER BY path", (host_id,))
        ctx["file_changes"] = db.query("SELECT * FROM file_changes WHERE host_id = ? ORDER BY id DESC LIMIT 200",
                                       (host_id,))
    if tab == "cron":
        ctx["crons"] = db.query("SELECT * FROM host_cron WHERE host_id = ? ORDER BY kind, source, line", (host_id,))
    from . import gitprojects
    ctx["git_count"] = db.one("SELECT COUNT(*) AS n FROM git_projects WHERE host_id = ?", (host_id,))["n"]
    ctx["git_behind"] = gitprojects.behind_count(db, host_id)
    if tab == "git":
        ctx["git_projects"] = gitprojects.list_projects(db, host_id)
        ctx["git_found"] = gitprojects.found(db, host_id)
        ctx["GIT_ACTIONS"], ctx["GIT_INTERVALS"] = gitprojects.ACTIONS, gitprojects.INTERVALS
    if tab == "vulns":
        from . import vulns
        from .seclog import entries
        ctx["seclog"] = entries(db, host_id, limit=50)
        ctx["vuln_covered"] = vulns.covered(host)
        ctx["vuln_hits"] = db.query(
            "SELECT v.*, a.summary, a.severity, a.cves, a.url, a.published FROM vuln_hits v JOIN vuln_advisories a "
            "ON a.id = v.advisory_id WHERE v.host_id = ? ORDER BY a.published DESC, v.package", (host_id,))
        ctx["vuln_groups"] = vulns.fix_states(db, host, vulns.group_hits(ctx["vuln_hits"]))
        ctx["cleanup_pkgs"] = vulns.cleanup_packages(db, host, ctx["vuln_groups"])
    if tab == "desired":
        from .web_plans import desired_context  # spät importieren (zirkulärer Import)
        ctx["desired"] = desired_context(db, host)
    if tab == "history":
        ctx["history"] = db.query("SELECT * FROM report_history WHERE host_id = ? ORDER BY ts DESC LIMIT 500",
                                  (host_id,))
    from . import cis
    ctx["cis_head"] = cis.host_summary(db, host_id)                       # Zahl am Reiter „CIS“
    if tab == "cis":
        from .api_cis import host_view
        ctx["cis"] = host_view(db, host)
        ctx["cis_show"] = request.query_params.get("show") or "open"
        rule = request.query_params.get("rule") or ""
        product = ctx["cis"].get("product") or ctx["cis"].get("target_product") or ""
        if rule and product:
            detail = cis.rule_detail(db, product, rule)
            mine = next((r for r in ctx["cis"].get("rules") or [] if r["id"] == rule), None)
            if detail or mine:
                ctx["cis_rule"] = dict(detail or {"id": rule, "title": (mine or {}).get("title", rule)},
                                       mine=mine, global_exc=next((e for e in cis.global_exceptions(db)
                                                                   if e["rule"] == rule), None))
    if host.get("vuln_count"):
        from . import vulns as _v
        ctx["vuln_actionable"] = _v.actionable_count(db, host)
    return render(request, "host.html", **ctx)



@router.get("/hosts/{host_id}/trends.json")
def host_trends(host_id: str, range: str = "1d", user: str = Depends(require_web_user),
                db: Database = Depends(get_db)):
    """Verlauf für die Diagramme im Reiter „Leistung“ (wie ``GET /api/v1/hosts/{id}/trends``)."""
    _host(db, host_id)
    from . import trends
    try:
        return trends.series(db, host_id, range)
    except ValueError as e:
        raise HTTPException(status_code=422, detail=str(e))

@router.post("/hosts/{host_id}/jobs")
def host_create_job(host_id: str, type: str = Form(...), packages: str = Form(""), pkg_pick: list[str] = Form([]),
                    win_pick: list[str] = Form([]), app_ids: list[str] = Form([]), app_all: str = Form(""),
                    message: str = Form(""),
                    security_only: str = Form(""), include_phased: str = Form(""),
                    delay_minutes: int = Form(1), container: str = Form(""), project: str = Form(""),
                    back: str = Form("jobs"), immediate: str = Form(""), enabled: str = Form(""),
                    checks: str = Form(""), stay: str = Form(""), user: str = Depends(web_role("operator")),
                    db: Database = Depends(get_db)):
    host = _host(db, host_id)
    require_host(db, user, host_id)
    tab = back if back in ("jobs", "containers", "drift", "updates", "overview", "vulns", "cron", "software",
                           "security") else "jobs"
    back_tab = back if re.match(r"^[a-z_-]{1,24}$", back or "") else "overview"     # Reiter, auf dem geklickt wurde
    if type == "install" and pkg_pick:
        packages = " ".join(pkg_pick)
    try:
        from .api import check_job_for_host
        check_job_for_host(host, type)
        extra = {"programs": win_pick} if type == "win_install" else {}
        if type == "app_update":
            extra = {"all": True} if app_all else {"ids": app_ids}
        if type == "mac_notify":
            from .appupdates import reminder_items, reminder_text
            extra = {"title": "IT-Hinweis: Updates", "message": message or reminder_text(db, host_id)}
            if not message:                      # Erinnerung: je Programm eine Mitteilung (Agent ab 0.2.1-mac)
                extra["items"] = reminder_items(db, host_id)
        if type == "verify":
            from . import verify
            extra = verify.parse(checks)
            if not (extra["services"] or extra["ports"] or extra["urls"]):
                extra["services"] = verify.running_services(db, host_id)     # leer = alle laufenden Dienste
            extra["wait_seconds"] = 30
        if include_phased:
            extra["include_phased"] = True
        params = validate_job(type, {"packages": packages, "security_only": bool(security_only),
                                     "delay_minutes": delay_minutes, "container": container,
                                     "project": project or container, "enabled": enabled, **extra}, db)
    except ValueError as e:
        return redirect(f"/hosts/{host_id}?tab={tab}", err=str(e))
    from .scheduling import update_lock_reason
    reason = update_lock_reason(db.get_host(host_id), type, explicit=True)
    if reason:
        return redirect(f"/hosts/{host_id}?tab={tab}", err=f"Paketänderungen gesperrt: {reason}")
    # Knopf mit Stand (Inventar aktualisieren, „Updates installieren“ bzw. „Agent aktualisieren“ im Seitenkopf):
    # auf der Seite bleiben, der Knopf zeigt „wartet …“/„läuft …“ und danach das Ergebnis (Job steht unter Jobs)
    button = "upgrade" if type in ("upgrade", "full_upgrade") else type
    stays = type == "refresh" or (stay and button in BUTTON_JOBS)
    if stays and (_button_job(db, host_id, button) or {}).get("busy"):
        return redirect(f"/hosts/{host_id}?tab={back_tab}")              # läuft schon – nicht doppelt anlegen
    job_id = db.create_job(host_id, type, params, created_by=user, immediate=bool(immediate), explicit=True)
    db.audit(user, "job.create", f"#{job_id} {type} auf {host_id}{' (sofort)' if immediate else ''}")
    if stays:
        return redirect(f"/hosts/{host_id}?tab={back_tab}")
    return redirect(f"/hosts/{host_id}?tab={tab}", msg=f"Job angelegt: {JOB_TYPES[type]}")


@router.post("/hosts/{host_id}/maintenance")
def host_maintenance(host_id: str, action: str = Form(...), duration: str = Form("2h"), reason: str = Form(""),
                     back: str = Form(""), user: str = Depends(web_role("operator")), db: Database = Depends(get_db)):
    from . import maintenance
    host = _host(db, host_id)
    require_host(db, user, host_id)
    target = local_path(back, f"/hosts/{host_id}")
    if action == "stop":
        maintenance.stop(db, host_id)
        db.audit(user, "host.maintenance_stop", host["hostname"])
        return redirect(target, msg="Wartungsmodus beendet")
    try:
        until = maintenance.start(db, host_id, maintenance.parse_duration(duration), reason, user)
    except ValueError as e:
        return redirect(target, err=str(e))
    when = dates.moment(usertz.local(until))
    db.audit(user, "host.maintenance", f"{host['hostname']} bis {when} {reason.strip()[:200]}")
    return redirect(target, msg=f"Wartungsmodus bis {when}")


@router.post("/hosts/{host_id}/ssh-password")
async def host_ssh_password(host_id: str, request: Request, user: str = Depends(web_role("operator")),
                            db: Database = Depends(get_db)):
    host = _host(db, host_id)
    require_host(db, user, host_id)
    form = await request.form()
    try:
        job_id = hostactions.ssh_password(db, host, form.get("mode"), form.getlist("users"), user)
    except ValueError as e:
        return redirect(f"/hosts/{host_id}?tab=accounts", err=str(e))
    return redirect(f"/hosts/{host_id}?tab=accounts", msg=f"Wird übernommen (Job #{job_id})")


@router.post("/hosts/{host_id}/diagnose")
def host_diagnose(host_id: str, topic: str = Form(...), unit: str = Form(""),
                  user: str = Depends(web_role("operator")), db: Database = Depends(get_db)):
    """Log/Status zu einem Thema vom Agent holen (nur lesende, fest vorgegebene Befehle)."""
    host = _host(db, host_id)
    require_host(db, user, host_id)
    try:
        job_id = hostactions.diagnose(db, host, topic, unit, user)
    except ValueError as e:
        return redirect(f"/hosts/{host_id}", err=str(e))
    return RedirectResponse(f"/jobs/{job_id}", status_code=303)


@router.post("/hosts/{host_id}/time")
def host_time(host_id: str, servers: list[str] = Form([]), timezone: str = Form(""),
              user: str = Depends(web_role("operator")), db: Database = Depends(get_db)):
    host = _host(db, host_id)
    require_host(db, user, host_id)
    try:   # ein Feld je Server (Seitenpanel) oder alles in einem Feld, Leerzeichen-getrennt
        job_id = hostactions.set_time(db, host, " ".join(s.strip() for s in servers if s.strip()), timezone, user)
    except ValueError as e:
        return redirect(f"/hosts/{host_id}#dlg-time", err=str(e))
    return RedirectResponse(f"/jobs/{job_id}", status_code=303)


@router.post("/hosts/{host_id}/dns")
def host_dns(host_id: str, dns: list[str] = Form([]), search: list[str] = Form([]),
             user: str = Depends(web_role("operator")), db: Database = Depends(get_db)):
    """DNS-Server ändern: im Soll-Zustand (Bauplan) speichern und das Netzwerk mit Rückabwicklung anwenden."""
    host = _host(db, host_id)
    require_host(db, user, host_id)
    try:
        job_id = hostactions.set_dns(db, host, " ".join(d.strip() for d in dns if d.strip()),
                                     " ".join(d.strip() for d in search if d.strip()), user)
    except ValueError as e:
        return redirect(f"/hosts/{host_id}#dlg-dns", err=str(e))
    return RedirectResponse(f"/jobs/{job_id}", status_code=303)


@router.post("/hosts/{host_id}/nics")
async def host_nic_add(host_id: str, request: Request, user: str = Depends(web_role("operator")),
                       db: Database = Depends(get_db)):
    """Netzwerkkarte nachträglich: bei Proxmox-VMs an die VM hängen, dann im System per Agent einrichten."""
    from .web_plans import nics_from_form
    host = _host(db, host_id)
    require_host(db, user, host_id)
    form = await request.form()
    raw = (nics_from_form(form) or [{}])[0]
    try:
        job_id, _ = hostactions.add_nic(db, host, raw, user)
    except ValueError as e:
        return redirect(f"/hosts/{host_id}?tab=network#nics", err=str(e))
    return RedirectResponse(f"/jobs/{job_id}", status_code=303)


@router.post("/hosts/{host_id}/nics/remove")
def host_nic_remove(host_id: str, mac: str = Form(""), interface: str = Form(""),
                    user: str = Depends(web_role("operator")), db: Database = Depends(get_db)):
    host = _host(db, host_id)
    require_host(db, user, host_id)
    try:
        job_id, _ = hostactions.remove_nic(db, host, mac, interface, user)
    except ValueError as e:
        return redirect(f"/hosts/{host_id}?tab=network#nics", err=str(e))
    return RedirectResponse(f"/jobs/{job_id}", status_code=303)


@router.post("/hosts/{host_id}/fix")
def host_fix(host_id: str, key: str = Form(...), user: str = Depends(web_role("operator")),
             db: Database = Depends(get_db)):
    """Fix vorbereiten: passenden Job als Entwurf anlegen – ausgeführt wird erst nach „Ausführen“."""
    host = _host(db, host_id)
    require_host(db, user, host_id)
    try:
        job_id, _, _ = hostactions.fix_draft(db, host, key, user)
    except ValueError as e:
        return redirect(f"/hosts/{host_id}", err=str(e))
    return RedirectResponse(f"/jobs/{job_id}", status_code=303)


@router.post("/jobs/{job_id}/retry")
def job_retry(job_id: int, request: Request, user: str = Depends(web_role("operator")),
              db: Database = Depends(get_db)):
    from .api import retry_job
    job = db.get_job(job_id)
    if not job:
        raise HTTPException(status_code=404)
    require_host(db, user, job["host_id"])
    try:
        new_id = retry_job(db, job, user, (current_user(request) or {}).get("role"), request.app.state.settings)
    except (ValueError, PermissionError) as e:
        return redirect(f"/jobs/{job_id}", err=str(e))
    return redirect(f"/jobs/{new_id}", msg=f"Erneut gestartet (Wiederholung von Job #{job_id})")


@router.post("/jobs/{job_id}/run")
def job_run(job_id: int, user: str = Depends(web_role("operator")), db: Database = Depends(get_db)):
    job = db.get_job(job_id)
    if not job:
        raise HTTPException(status_code=404)
    require_host(db, user, job["host_id"])
    if not db.run_draft(job_id):
        return redirect(f"/jobs/{job_id}", err="Kein Entwurf (schon ausgeführt oder verworfen)")
    db.audit(user, "job.run_draft", f"#{job_id} {job['type']}")
    return redirect(f"/jobs/{job_id}", msg="Wird ausgeführt")


@router.post("/jobs/{job_id}/now")
def job_now(job_id: int, back: str = Form(""), user: str = Depends(web_role("operator")),
            db: Database = Depends(get_db)):
    """Wartenden Job sofort ausliefern – ohne auf das Wartungsfenster zu warten (Update-Sperren gelten weiter)."""
    job = db.get_job(job_id)
    if not job:
        raise HTTPException(status_code=404)
    require_host(db, user, job["host_id"])
    if db.execute("UPDATE jobs SET immediate = 1 WHERE id = ? AND status = 'pending'", (job_id,)).rowcount != 1:
        return redirect(f"/jobs/{job_id}", err="Job wartet nicht mehr")
    db.audit(user, "job.now", f"#{job_id} {job['type']} (ohne Wartungsfenster)")
    target = local_path(back, f"/jobs/{job_id}")
    return redirect(target, msg=f"Job #{job_id} wird sofort ausgeführt")


@router.post("/hosts/{host_id}/root")
def host_root(host_id: str, ssh: str = Form("no"), password: str = Form(""), lock: str = Form(""),
              keys: str = Form(""), user: str = Depends(web_role("operator")), db: Database = Depends(get_db)):
    """root-Konto auf einem Host: Passwort setzen/sperren, SSH-Anmeldung als root."""
    host = _host(db, host_id)
    require_host(db, user, host_id)
    try:
        job_id = hostactions.set_root(db, host, ssh, password, bool(lock), keys, user)
    except ValueError as e:
        return redirect(f"/hosts/{host_id}?tab=accounts", err=str(e))
    return RedirectResponse(f"/jobs/{job_id}", status_code=303)


@router.post("/hosts/{host_id}/update-lock")
def host_update_lock(host_id: str, lock: str = Form(""), reason: str = Form(""),
                     user: str = Depends(web_role("operator")), db: Database = Depends(get_db)):
    host = _host(db, host_id)
    require_host(db, user, host_id)
    db.execute("UPDATE hosts SET update_lock = ?, update_lock_reason = ? WHERE id = ?",
               (1 if lock else 0, reason.strip()[:200] or None, host_id))
    db.audit(user, "host.update_lock" if lock else "host.update_unlock", f"{host['hostname']} {reason.strip()[:200]}")
    return redirect(f"/hosts/{host_id}?tab=updates", msg="Paketänderungen gesperrt" if lock else "Sperre aufgehoben")


@router.post("/hosts/{host_id}/issues/ack")
def host_issue_ack(host_id: str, key: str = Form(...), note: str = Form(""), undo: str = Form(""),
                   user: str = Depends(web_role("operator")), db: Database = Depends(get_db)):
    """Abweichung bestätigen (zählt nicht mehr, bis sich die Meldung ändert) bzw. Bestätigung zurücknehmen."""
    host = _host(db, host_id)
    require_host(db, user, host_id)
    if undo:
        drift.unack_issue(db, host_id, key)
        db.audit(user, "issue.unack", f"{host['hostname']}: {key}")
        return redirect(f"/hosts/{host_id}?tab=drift", msg="Wieder offen")
    drift.ack_issue(db, host_id, key, note, user)
    db.audit(user, "issue.ack", f"{host['hostname']}: {key} {note.strip()[:100]}")
    return redirect(f"/hosts/{host_id}?tab=drift", msg="Bestätigt – zählt nicht mehr als Abweichung")


@router.post("/hosts/{host_id}/meta")
async def host_meta(host_id: str, request: Request, user: str = Depends(web_role("operator")),
                    db: Database = Depends(get_db)):
    """Zuordnung: Profil, Tags und (nur Admins) feste Gruppen – aus dem Seitenpanel „Zuordnung“."""
    host = _host(db, host_id)
    require_host(db, user, host_id)
    form = await request.form()
    profile = str(form.get("profile") or "")
    tags = ", ".join(t.strip() for t in form.getlist("tags") for t in str(t).split(",") if t.strip())
    if profile and not db.get_profile(profile):
        return redirect(f"/hosts/{host_id}#dlg-assign", err="Profil existiert nicht")
    if profile and host.get("pve_node"):
        return redirect(f"/hosts/{host_id}", err="Proxmox-Node: feste Kategorie ohne Profil – syschecker gleicht dort "
                                                 "nur ab und ändert nichts")
    db.update_host_meta(host_id, profile=profile, tags=tags)
    if form.get("groups_sent") and has_role((current_user(request) or {}).get("role", ""), "admin"):
        from . import groups
        wanted = set(form.getlist("groups"))
        if groups.assign_host(db, host, wanted):
            db.audit(user, "group.assign", f"{host['hostname']}: {', '.join(sorted(wanted)) or '–'}")
    return redirect(f"/hosts/{host_id}", msg="Gespeichert")


@router.post("/hosts/{host_id}/account")
async def host_account(host_id: str, request: Request, user: str = Depends(web_role("operator")),
                       db: Database = Depends(get_db)):
    """Konto sperren, entsperren oder löschen – hier und auf den angehakten weiteren Maschinen."""
    from . import accountops
    host = _host(db, host_id)
    require_host(db, user, host_id)
    form = await request.form()
    name, op, back = str(form.get("name") or ""), str(form.get("op") or ""), f"/hosts/{host_id}?tab=accounts"
    try:
        done = accountops.run(db, user, host, name, op, [str(i) for i in form.getlist("host_ids")],
                              form.get("remove_home") == "1")
    except (ValueError, hostplan.PlanError) as e:
        return redirect(back, err=str(e))
    db.audit(user, f"account.{op}", f"{name}: {', '.join(done)}")
    return redirect(back, msg=f"{name} {accountops.BUSY[op]}: {', '.join(done)}")


@router.post("/hosts/{host_id}/remind")
def host_remind(host_id: str, user: str = Depends(web_role("operator")), db: Database = Depends(get_db)):
    """iPhone/iPad: Erinnerung per Apple Push (ohne Inhalt) – das Gerät zeigt, was zu tun ist."""
    from . import mobile
    from .permissions import may_operate
    host = _host(db, host_id)
    if not mobile.is_mobile(host) or not may_operate(db, user, host_id):
        raise HTTPException(status_code=404)
    error = mobile.remind(db, host, user)
    return redirect(f"/hosts/{host_id}", err=error) if error else \
        redirect(f"/hosts/{host_id}", msg="Erinnerung gesendet")


@router.post("/provisioning/mobile-qr", response_class=HTMLResponse)
def provisioning_mobile_qr(request: Request, label: str = Form(""), user: str = Depends(web_role("operator")),
                           db: Database = Depends(get_db), settings=Depends(get_settings)):
    """QR-Code für ein iPhone/iPad (Einmal-Token, 7 Tage)."""
    from . import mobile
    qr = mobile.enroll_qr(db, settings, base_url(request), user, label.strip()[:60])
    return render(request, "mobile_qr.html", qr=qr, qr_svg=mfa.qr_svg(qr["payload"]), label=label.strip()[:60])


@router.post("/provisioning/mobile-settings")
def provisioning_mobile_settings(feed_url: str = Form(""), stale_days: int = Form(7),
                                 user: str = Depends(web_role("admin")), db: Database = Depends(get_db)):
    from . import mobile
    try:
        mobile.save_config(db, feed_url, stale_days)
    except ValueError as e:
        return redirect("/provisioning#existing", err=str(e))
    mobile.refresh_feed(db)
    return redirect("/provisioning#existing", msg="Einstellungen für iPhone/iPad gespeichert")


@router.post("/hosts/{host_id}/delete")
def host_delete(host_id: str, delete_vm: str = Form(""), confirm_name: str = Form(""),
                user: str = Depends(web_role("admin")), db: Database = Depends(get_db)):
    host = _host(db, host_id)
    msg = f"Host {host['hostname']} aus syschecker entfernt"
    if not delete_vm and confirm_name.strip() != host["hostname"]:
        return redirect(f"/hosts/{host_id}#dlg-delete", err="Nicht entfernt: zur Bestätigung den Hostnamen exakt eingeben")
    if delete_vm:
        from . import proxmox, vms
        vm = vms.vm_for_host(db, host_id)
        if not vm or vm.get("template"):
            return redirect(f"/hosts/{host_id}#dlg-delete", err="Zu diesem Host gibt es keine Proxmox-VM")
        if confirm_name.strip() != (vm["name"] or str(vm["vmid"])):
            return redirect(f"/hosts/{host_id}#dlg-delete", err="VM nicht gelöscht: zur Bestätigung den VM-Namen exakt eingeben")
        try:
            vms.delete(db, vm["cluster_id"], vm["vmid"], by=user)
        except proxmox.ProxmoxError as e:
            return redirect(f"/hosts/{host_id}", err=f"VM-Löschen fehlgeschlagen, Host bleibt: {e}")
        db.audit(user, "vm.delete", f"{vm['cluster']}/{vm['vmid']} {vm['name']} (mit Host)")
        msg = f"Host {host['hostname']} entfernt und VM {vm['vmid']} ({vm['name']}) in Proxmox gelöscht"
    db.delete_host(host_id)
    db.audit(user, "host.delete", host["hostname"])
    return redirect("/servers", msg=msg)


# --------------------------------------------------------------------------
# Pakete, Kernel, Drift
# --------------------------------------------------------------------------

@router.get("/packages", response_class=HTMLResponse)
def packages(request: Request, q: str = "", only_updates: str = "", show: str = "",
             user: str = Depends(require_web_user), db: Database = Depends(get_db)):
    show = show if show in ("updates", "security") else ("updates" if only_updates else "")
    if show:
        rows = db.query(
            "SELECT name, COUNT(DISTINCT host_id) AS hosts, COUNT(DISTINCT new_version) AS versions, "
            "MAX(security) AS security, MAX(new_version) AS new_version FROM updates WHERE name LIKE ? "
            + ("AND security = 1 " if show == "security" else "") +
            "GROUP BY name ORDER BY security DESC, hosts DESC, name LIMIT 1000", (f"%{q}%",))
    else:
        rows = db.query(
            "SELECT p.name, COUNT(DISTINCT p.host_id) AS hosts, COUNT(DISTINCT p.version) AS versions, "
            "(SELECT COUNT(DISTINCT u.host_id) FROM updates u WHERE u.name = p.name) AS outdated, "
            "(SELECT MAX(u.security) FROM updates u WHERE u.name = p.name) AS security "
            "FROM packages p WHERE p.name LIKE ? GROUP BY p.name ORDER BY p.name LIMIT 1000", (f"%{q}%",))
    counts = db.one("SELECT (SELECT COUNT(DISTINCT name) FROM packages) AS total, "
                    "(SELECT COUNT(DISTINCT name) FROM updates) AS updates, "
                    "(SELECT COUNT(DISTINCT name) FROM updates WHERE security = 1) AS security, "
                    "(SELECT COUNT(*) FROM hosts) AS hosts")
    return render(request, "packages.html", rows=rows, q=q, show=show, only_updates=show == "updates", counts=counts)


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
    by_version = dict(sorted(by_version.items(), key=lambda kv: -len(kv[1])))   # häufigste Version zuerst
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
    counts = db.one("SELECT COUNT(*) AS total, SUM(problem != '') AS problems, "
                    "SUM(update_available = 1 OR recreate_needed = 1) AS updates, SUM(state != 'running') AS stopped "
                    "FROM containers")
    return render(request, "containers.html", rows=rows, q=q, filter=filter, counts=counts,
                  images=sorted(images.items()))


def kernel_overview(db: Database) -> dict:
    """Kernel-Stände der Flotte, ausstehende Kernel-Updates, Hosts mit ausstehendem Neustart (Web und API)."""
    hosts = db.list_hosts()
    by_kernel: dict[str, list] = defaultdict(list)
    for h in hosts:
        by_kernel[h["kernel"] or "unbekannt"].append(h)
    pending = db.query(
        "SELECT h.id, h.hostname, h.kernel, u.name, u.new_version FROM updates u JOIN hosts h ON h.id = u.host_id "
        "WHERE u.name LIKE 'linux-image-%' OR u.name IN ('kernel', 'kernel-core') ORDER BY h.hostname")
    return {"by_kernel": sorted(by_kernel.items(), key=lambda kv: -len(kv[1])), "pending": pending,
            "reboot_hosts": [h for h in hosts if h["reboot_required"]]}


@router.get("/kernels", response_class=HTMLResponse)
def kernels(request: Request, user: str = Depends(require_web_user), db: Database = Depends(get_db)):
    return render(request, "kernels.html", **kernel_overview(db))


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

# Massenaktion: Jobs, die ohne weitere Angaben für viele Hosts sinnvoll sind


@router.get("/jobs", response_class=HTMLResponse)
def jobs(request: Request, role: str = "server", status: str = "", q: str = "", area: str = "",
         user: str = Depends(require_web_user), db: Database = Depends(get_db)):
    """Alle Aktivitäten: Aufträge an die Agents und Server-Aufgaben (VM-Sicherung, Wiederherstellen, Umzug …)."""
    from . import tasks as tasks_mod
    from .scheduling import annotate_jobs
    hide_git = db.get_setting(f"jobs_hide_git:{user}") == "1"   # „Git-Projekt abgleichen“ ausblenden (je Benutzer)
    rows = annotate_jobs(db, db.list_jobs(limit=300, include_active=True, hide_git=hide_git)) if area != "server" else []
    if area != "hosts":
        for t in tasks_mod.recent(db, 300):
            rows.append({"task": True, "id": t["id"], "type": t["kind"], "title": t["title"], "status": t["status"],
                         "created_at": t["started_at"], "finished_at": t["finished_at"], "created_by": t["created_by"],
                         "hostname": t["target"], "target_url": t["target_url"], "message": t["message"],
                         "kind_label": t["kind_label"], "params": {}, "resolved_by": t.get("resolved_by"),
                         "resolved_note": t.get("resolved_by") or "", "exit_code": None,
                         "cancellable": t["cancellable"]})
        rows.sort(key=lambda j: -(j["created_at"] or 0))
    # „retry“ = kurzer Fehlschlag eines automatischen Abrufs, der neue Versuch ist ein eigener Job – also erledigt
    groups = {"open": ("pending", "running", "draft"), "failed": ("failed",), "success": ("success",),
              "cancelled": ("cancelled",)}
    # Fehlschläge, die später erfolgreich wiederholt wurden, sind erledigt: nicht mehr unter „fehlgeschlagen“
    in_group = (lambda j, k: j["status"] in groups[k] and not (k == "failed" and j.get("resolved_by")))
    counts = {k: sum(1 for j in rows if in_group(j, k)) for k in groups}
    counts["all"] = len(rows)
    if status in groups:
        rows = [j for j in rows if in_group(j, status)]
    if q:
        ql = q.lower()
        rows = [j for j in rows if ql in (j.get("hostname") or "").lower() or ql in j["type"].lower()
                or ql in JOB_TYPES.get(j["type"], "").lower() or ql == str(j["id"])
                or ql in (j.get("title") or "").lower() or ql in (j.get("kind_label") or "").lower()]
    return render(request, "jobs.html", jobs=rows, counts=counts, status=status, q=q, area=area,
                  profiles=db.list_profiles(), hide_git=hide_git,
                  bulk_role=role if role in ROLE_FILTERS else "server", BULK_ACTIONS=BULK_ACTIONS,
                  BULK_MORE=BULK_MORE, BULK_TARGETS=BULK_TARGETS)


@router.post("/jobs/hide-git")
def jobs_hide_git(hide: str = Form(""), back: str = Form("/jobs"), user: str = Depends(require_web_user),
                  db: Database = Depends(get_db)):
    """Git-Abgleiche (Job-Art git_status) in der Job-Liste aus- bzw. wieder einblenden – nur die Anzeige, die
    Abgleiche laufen weiter."""
    db.set_setting(f"jobs_hide_git:{user}", "1" if hide == "1" else "")
    return redirect(back if back.startswith("/jobs") else "/jobs",
                    msg="Git-Abgleiche ausgeblendet – sie laufen weiter" if hide == "1" else "Git-Abgleiche werden wieder angezeigt")


@router.get("/jobs/{job_id}", response_class=HTMLResponse)
def job_detail(request: Request, job_id: int, user: str = Depends(require_web_user), db: Database = Depends(get_db)):
    job = db.get_job(job_id)
    if not job:
        raise HTTPException(status_code=404, detail="Job nicht gefunden")
    from .jobhints import explain
    from .safety import job_note
    from .updateguard import for_job
    from .cleanup import job_limit
    from .scheduling import annotate_jobs
    job = annotate_jobs(db, [job])[0]                 # held_until: Wartungsfenster, eingereiht hinter Sicherungen …
    return render(request, "job.html", job=job, snapshot_note=job_note(job), hints=explain(job),
                  job_deadline=(job["started_at"] + job_limit(job)) if job.get("started_at") else None,
                  guard=for_job(db, job_id))


@router.get("/tasks/{task_id}", response_class=HTMLResponse)
def task_detail(request: Request, task_id: int, user: str = Depends(require_web_user), db: Database = Depends(get_db)):
    """Server-Aufgabe mit Ablauf-Protokoll (aktualisiert sich, solange sie läuft)."""
    from . import tasks as tasks_mod
    t = tasks_mod.get(db, task_id)
    if not t:
        raise HTTPException(status_code=404, detail="Aufgabe nicht gefunden")
    return render(request, "task.html", t=t)


@router.post("/tasks/{task_id}/cancel")
def task_cancel(task_id: int, user: str = Depends(web_role("operator")), db: Database = Depends(get_db)):
    """Laufende Sicherung bzw. Wiederherstellungstest abbrechen (hält am nächsten sicheren Punkt an)."""
    from . import tasks as tasks_mod
    if tasks_mod.request_cancel(db, task_id, user):
        db.audit(user, "task.cancel", f"S{task_id}")
        return redirect(f"/tasks/{task_id}", msg="Abbruch angefordert – eine laufende Proxmox-Sicherung wird "
                                                 "gestoppt, sonst endet die Aufgabe nach dem aktuellen Schritt")
    return redirect(f"/tasks/{task_id}", err="Aufgabe läuft nicht mehr oder lässt sich nicht abbrechen")


@router.get("/jobs/{job_id}/live")
def job_live(job_id: int, user: str = Depends(require_web_user), db: Database = Depends(get_db)):
    """Status und Ausgabe für die Live-Anzeige der Job-Seite (z. B. Diagnose-Logs ohne Neuladen)."""
    job = db.get_job(job_id)
    if not job:
        raise HTTPException(status_code=404, detail="Job nicht gefunden")
    from .scheduling import annotate_jobs
    job = annotate_jobs(db, [job])[0]
    return {"status": job["status"], "output": job.get("output") or "", "exit_code": job.get("exit_code"),
            "started_at": job.get("started_at"), "finished_at": job.get("finished_at"),
            "held_until": job.get("held_until") or ""}


@router.post("/jobs/{job_id}/cancel")
def job_cancel(job_id: int, user: str = Depends(web_role("operator")), db: Database = Depends(get_db)):
    job = db.get_job(job_id)
    if job:
        require_host(db, user, job["host_id"])
    if db.cancel_job(job_id, running=True, by=user):
        from . import updateguard
        updateguard.on_job_result(db, job_id)               # geprüftes Update: Funktionsprüfung entscheidet
        db.audit(user, "job.cancel", f"#{job_id} {(job or {}).get('type', '')}")
        return redirect(f"/jobs/{job_id}", msg="Job abgebrochen" + (
            " – der Agent beendet ihn beim nächsten Lebenszeichen" if (job or {}).get("status") == "running" else ""))
    return redirect(f"/jobs/{job_id}", err="Job ist schon abgeschlossen")


def _back_jobs(back: str, fallback: str) -> str:
    back = str(back or "")
    return back if back.startswith(("/jobs", "/tasks/", "/hosts/")) and "//" not in back else fallback


@router.post("/jobs/resolve-failed")
def jobs_resolve_failed(back: str = Form("/jobs?status=failed"), user: str = Depends(web_role("operator")),
                        db: Database = Depends(get_db)):
    """Alle offenen Fehlschläge (Jobs der eigenen Hosts und Server-Aufgaben) als erledigt markieren."""
    from . import tasks as tasks_mod
    from .permissions import allowed_ids
    ids = allowed_ids(db, user)
    n = db.resolve_failed_jobs(user, sorted(ids) if ids is not None else None) + tasks_mod.resolve_failed(db, user)
    db.audit(user, "job.resolve_all", f"{n} Fehlschläge als erledigt markiert")
    return redirect(_back_jobs(back, "/jobs?status=failed"),
                    msg=f"{pl_count(n, 'Fehlschlag|Fehlschläge')} als erledigt markiert" if n
                    else "Keine offenen Fehlschläge")


@router.post("/jobs/{job_id}/resolve")
def job_resolve(job_id: int, back: str = Form(""), user: str = Depends(web_role("operator")),
                db: Database = Depends(get_db)):
    """Fehlgeschlagenen Job als erledigt markieren: bleibt sichtbar, zählt aber nicht mehr als Fehlschlag."""
    job = db.get_job(job_id)
    if not job:
        raise HTTPException(status_code=404)
    require_host(db, user, job["host_id"])
    target = _back_jobs(back, f"/jobs/{job_id}")
    if not db.resolve_job(job_id, user):
        return redirect(target, err="Nur offene Fehlschläge lassen sich als erledigt markieren")
    db.audit(user, "job.resolve", f"#{job_id} {job['type']} auf {job['hostname']}")
    return redirect(target, msg=f"Job #{job_id} als erledigt markiert")


@router.post("/jobs/{job_id}/delete")
def job_delete(job_id: int, back: str = Form(""), user: str = Depends(web_role("admin")),
               db: Database = Depends(get_db)):
    job = db.get_job(job_id)
    if not job:
        raise HTTPException(status_code=404)
    require_host(db, user, job["host_id"])
    err = db.delete_job(job_id)
    if err:
        return redirect(_back_jobs(back, f"/jobs/{job_id}"), err=err)
    db.audit(user, "job.delete", f"#{job_id} {job['type']} auf {job['hostname']} ({job['status']})")
    target = _back_jobs(back, "/jobs")
    return redirect("/jobs" if target.startswith(f"/jobs/{job_id}") else target, msg=f"Job #{job_id} gelöscht")


@router.post("/tasks/{task_id}/resolve")
def task_resolve(task_id: int, back: str = Form(""), user: str = Depends(web_role("operator")),
                 db: Database = Depends(get_db)):
    from . import tasks as tasks_mod
    target = _back_jobs(back, f"/tasks/{task_id}")
    if not tasks_mod.resolve(db, task_id, user):
        return redirect(target, err="Nur offene Fehlschläge lassen sich als erledigt markieren")
    db.audit(user, "task.resolve", f"S{task_id}")
    return redirect(target, msg=f"Aufgabe S{task_id} als erledigt markiert")


@router.post("/tasks/{task_id}/delete")
def task_delete(task_id: int, back: str = Form(""), user: str = Depends(web_role("admin")),
                db: Database = Depends(get_db)):
    from . import tasks as tasks_mod
    t = tasks_mod.get(db, task_id)
    err = tasks_mod.delete(db, task_id)
    if err:
        return redirect(_back_jobs(back, f"/tasks/{task_id}"), err=err)
    db.audit(user, "task.delete", f"S{task_id} {(t or {}).get('title', '')}")
    target = _back_jobs(back, "/jobs")
    return redirect("/jobs" if target.startswith(f"/tasks/{task_id}") else target, msg=f"Aufgabe S{task_id} gelöscht")


# --------------------------------------------------------------------------
# Profile
# --------------------------------------------------------------------------

def _lines(text: str) -> list[str]:
    return [line.strip() for line in (text or "").splitlines() if line.strip()]


@router.get("/profiles", response_class=HTMLResponse)
def profiles(request: Request, user: str = Depends(require_web_user), db: Database = Depends(get_db)):
    counts = Counter(h["profile"] for h in db.list_hosts())
    from . import proxmox
    return render(request, "profiles.html", profiles=db.list_profiles(), counts=counts,
                  pve_names={c["id"]: c["name"] for c in proxmox.list_clusters(db)})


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
    return render(request, "profile.html", profile=profile, is_new=is_new, pve=_profile_templates(db, profile),
                  installer=installers.installer(profile), family=installers.family(profile),
                  enroll_token=_visible_token(request, db.get_setting("enroll_token")), base=base_url(request))


def _profile_templates(db: Database, profile: dict) -> list[dict]:
    """Proxmox-Umgebungen mit ihren Templates (Stand des letzten VM-Abgleichs) für die Auswahl im Profil.
    Templates, deren Name zur Distribution/Version des Profils passt, stehen oben und sind markiert."""
    from . import proxmox
    want = ((profile.get("install") or {}).get("pve_templates") or {})
    osid = (profile.get("os_id") or "").lower()
    ver = (profile.get("os_version") or "").lower()
    keys = [k for k in (ver, ver.replace(".", "")) if k]

    def fits(name: str) -> bool:
        n = name.lower()
        return bool(osid and osid in n and (not keys or any(k in n for k in keys)))
    out = []
    for c in proxmox.list_clusters(db):
        tpls = [{"vmid": r["vmid"], "name": r["name"], "node": r["node"], "fits": fits(r["name"] or "")}
                for r in db.query("SELECT vmid, name, node FROM proxmox_vms WHERE cluster_id = ? AND template = 1 "
                                  "ORDER BY vmid", (c["id"],))]
        tpls.sort(key=lambda t: (not t["fits"], t["vmid"]))
        cur = int(want.get(str(c["id"])) or 0)
        if cur and not any(t["vmid"] == cur for t in tpls):
            tpls.insert(0, {"vmid": cur, "name": "nicht (mehr) gefunden", "node": "", "fits": False, "missing": True})
        out.append({"id": c["id"], "name": c["name"], "current": cur, "templates": tpls})
    return out


def _pkgs(values: list[str]) -> list[str]:
    """Paketauswahl (mehrere Werte, ältere Formulare: Text mit Komma/Zeilen)."""
    return list(dict.fromkeys(p for v in values for p in _lines(v.replace(",", "\n")) if p))


@router.post("/profiles/{name}")
async def profile_save(request: Request, name: str, new_name: str = Form(""), description: str = Form(""),
                 os_id: str = Form("ubuntu"), os_version: str = Form(""), kernel_pattern: str = Form(""),
                 required_packages: str = Form(""), forbidden_packages: str = Form(""),
                 required_containers: str = Form(""), required_users: str = Form(""),
                 forbidden_users: str = Form(""), allowed_admins: str = Form(""), required_services: str = Form(""),
                 forbidden_services: str = Form(""), expected_dns: str = Form(""), firewall_required: str = Form(""),
                 allowed_ports: str = Form(""), locale: str = Form(""),
                 keyboard: str = Form(""), timezone: str = Form(""), username: str = Form(""),
                 password: str = Form(""), ssh_keys: str = Form(""), storage_layout: str = Form("lvm"),
                 hostname_prefix: str = Form(""), extra_packages: list[str] = Form([]), iso_url: str = Form(""),
                 netboot_path: str = Form(""), kernel_params: str = Form(""), late_commands: str = Form(""),
                 vm_packages: list[str] = Form([]), updates: str = Form("security"), mirror: str = Form(""),
                 disk: str = Form(""), ntp_servers: str = Form(""), dns: str = Form(""), search: str = Form(""),
                 main_ssh_password: str = Form(""), root_ssh: str = Form("no"), root_password: str = Form(""),
                 root_password_clear: str = Form(""), root_keys: str = Form(""),
                 user: str = Depends(web_role("admin")), db: Database = Depends(get_db)):
    target = (new_name or name).strip()
    try:
        time_net = {"ntp_servers": hostplan.normalize_ntp(ntp_servers), "dns": hostplan.normalize_dns(dns),
                    "search": hostplan.normalize_search(search)}
        if timezone.strip() and not hostplan.TZ_RE.match(timezone.strip()):
            raise hostplan.PlanError("Ungültige Zeitzone (z. B. Europe/Berlin)")
    except hostplan.PlanError as e:
        return redirect(f"/profiles/{name}", err=str(e))
    if name == "_new" or not db.get_profile(name):
        if not PROFILE_NAME_RE.match(target) or target == "_new":
            return redirect("/profiles/_new", err="Ungültiger Profilname (a-z, 0-9, . _ -)")
        if db.get_profile(target):
            return redirect("/profiles/_new", err="Profil existiert bereits")
        existing_install: dict = {}
    else:
        target = name
        existing_install = db.get_profile(name)["install"]

    old_root = existing_install.get("root") or {}
    try:
        root_cfg = hostplan.normalize_root({
            "ssh": root_ssh or "no", "password": root_password or None, "ssh_keys": root_keys,
            "password_hash": "" if root_password_clear else old_root.get("password_hash", "")})
    except hostplan.PlanError as e:
        return redirect(f"/profiles/{name}", err=str(e))
    password_hash = existing_install.get("password_hash", "")
    if password.strip():
        password_hash = password.strip() if is_crypt_hash(password.strip()) else sha512_crypt(password)
    install = {
        **existing_install,
        "locale": locale.strip(), "keyboard": keyboard.strip(), "timezone": timezone.strip(),
        "username": username.strip() or "admin", "password_hash": password_hash,
        "ssh_keys": _lines(ssh_keys), "storage_layout": storage_layout,
        "hostname_prefix": hostname_prefix.strip(), "extra_packages": _pkgs(extra_packages),
        "iso_url": iso_url.strip(), "netboot_path": netboot_path.strip(), "kernel_params": kernel_params.strip(),
        "late_commands": _lines(late_commands), "vm_packages": _pkgs(vm_packages),
        "updates": updates if updates in ("security", "all") else "security",
        "mirror": mirror.strip(), "disk": disk.strip(), **time_net, "root": root_cfg,
        "ssh_password": bool(main_ssh_password),
    }
    from . import pkgcatalog
    try:
        pkgcatalog.check(db, install["extra_packages"] + install["vm_packages"], "Profil")
    except ValueError as e:
        return redirect(f"/profiles/{name}", err=str(e))
    # weitere Benutzer (zusätzlich zum Hauptbenutzer), Passwort leer = nur SSH-Key
    from .web_plans import access_from_form, users_from_form  # spät importieren (zirkulärer Import)
    form = await request.form()
    old_hashes = {u.get("name"): u.get("password_hash") for u in existing_install.get("users") or []}
    extra_users = []
    try:
        for u in users_from_form(form):
            if not u["password"] and not u["password_hash"] and form.get(f"keep_pw_{u['name']}") == "1":
                u["password_hash"] = old_hashes.get(u["name"]) or ""
            extra_users.append(hostplan.normalize_user(u))
    except hostplan.PlanError as e:
        return redirect(f"/profiles/{name}", err=f"Benutzer: {e}")
    install["users"] = extra_users
    from .serviceaccess import normalize_entries
    try:
        install["service_access"] = normalize_entries(access_from_form(form), [u["name"] for u in extra_users],
                                                      existing_install.get("service_access"))
    except hostplan.PlanError as e:
        return redirect(f"/profiles/{name}", err=str(e))
    # Proxmox-Template je Umgebung (Vorauswahl im Bauplan)
    install["pve_templates"] = {k[len("pve_template_"):]: str(v).strip() for k, v in form.items()
                                if k.startswith("pve_template_") and str(v).strip()}
    new_profile = {"name": target, "description": description.strip(), "os_id": os_id.strip(),
                   "os_version": os_version.strip(), "kernel_pattern": kernel_pattern.strip(),
                   "required_packages": required_packages, "forbidden_packages": forbidden_packages,
                   "required_containers": required_containers, "required_users": required_users,
                   "forbidden_users": forbidden_users, "allowed_admins": allowed_admins,
                   "required_services": required_services, "forbidden_services": forbidden_services,
                   "expected_dns": expected_dns, "firewall_required": "1" if firewall_required else "",
                   "allowed_ports": allowed_ports, "install": install}
    try:
        hostplan.check_profile(db, new_profile)
    except hostplan.PlanError as e:
        return redirect(f"/profiles/{name}", err=str(e))
    db.save_profile(new_profile)
    db.audit(user, "profile.save", target)
    return redirect(f"/profiles/{target}", msg="Profil gespeichert")


@router.post("/profiles/{name}/apply-time")
def profile_apply_time(name: str, user: str = Depends(web_role("admin")), db: Database = Depends(get_db)):
    """NTP-Server und Zeitzone auf alle Hosts mit diesem Profil anwenden (Bauplan-NTP hat Vorrang)."""
    profile = db.get_profile(name)
    if not profile:
        raise HTTPException(status_code=404)
    n = hostactions.profile_apply_time(db, profile, user)
    return redirect(f"/profiles/{name}", msg=f"Zeit/NTP wird auf {pl_count(n, 'Host|Hosts')} gesetzt" if n else
                    "Keine Hosts mit diesem Profil (oder keine NTP-Server/Zeitzone eingetragen)")


@router.post("/profiles/{name}/clear-password")
def profile_clear_password(name: str, user: str = Depends(web_role("admin")), db: Database = Depends(get_db)):
    profile = db.get_profile(name)
    if not profile:
        raise HTTPException(status_code=404)
    hostactions.profile_clear_password(db, profile, user)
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
    from . import mobile
    boot_dir = Path(settings.boot_dir)
    boot_trees = sorted(p.name for p in boot_dir.iterdir() if p.is_dir()) if boot_dir.is_dir() else []
    release = signing.agent_release(settings)
    agent_states: dict = {}
    for h in db.list_hosts():
        h["facts"] = (db.get_host(h["id"]) or {}).get("facts") or {}
        agent_states.setdefault(signing.update_state(h, signing.release_for(settings, h)), []).append(h)
    return render(request, "provisioning.html", release=release, win_release=signing.windows_release(settings),
                  agent_states=agent_states,
                  key_fp=signing.key_fingerprint(release.get("pubkey", "")),
                  enroll_token=_visible_token(request, db.get_setting("enroll_token")),
                  client_token=_visible_token(request, enrollment.client_token(db)),
                  mobile_cfg=mobile.config(db), mobile_feed=mobile.feed(db),
                  api_token=_visible_token(request, request.app.state.api_token), base=base_url(request), profiles=db.list_profiles(),
                  machines=db.list_machines(), default_profile=default_profile_name(db),
                  pxe_unknown_action=db.get_setting("pxe_unknown_action") or "menu", boot_trees=boot_trees,
                  public_url_set=bool(settings.public_url), one_time=enrollment.list_tokens(db),
                  token_from_env=bool(db.get_setting("enroll_token_from_env")),
                  global_enroll=enrollment.global_enroll_enabled(db), now=int(time.time()),
                  host_approval=enrollment.approval_required(db),
                  ca_fingerprint=_ca_fingerprint(settings), require_https=settings.require_https,
                  provisioning_url=settings.provisioning_url)


@router.post("/provisioning/settings")
def provisioning_settings(default_profile: str = Form(""), pxe_unknown_action: str = Form("menu"),
                          user: str = Depends(web_role("admin")), db: Database = Depends(get_db)):
    adminops.set_provisioning(db, default_profile, pxe_unknown_action)
    return redirect("/provisioning", msg="Einstellungen gespeichert")


@router.post("/provisioning/machines")
def machine_save(mac: str = Form(...), hostname: str = Form(...), profile: str = Form(""), notes: str = Form(""),
                 user: str = Depends(web_role("operator")), db: Database = Depends(get_db)):
    require_machine(db, user, mac)
    try:
        hostname = hostactions.save_machine(db, mac, hostname, profile, notes)
    except ValueError as e:
        return redirect("/provisioning", err=str(e))
    return redirect("/provisioning", msg=f"Maschine {hostname} gespeichert")


@router.post("/provisioning/machines/{mac}/reinstall")
def machine_reinstall(mac: str, enable: str = Form("1"), user: str = Depends(web_role("operator")),
                      db: Database = Depends(get_db)):
    require_machine(db, user, mac)
    db.set_machine_reinstall(mac, enable == "1")
    db.audit(user, "machine.reinstall" if enable == "1" else "machine.reinstall_off", mac)
    return redirect("/provisioning", msg="Neuinstallation vorgemerkt" if enable == "1" else "Neuinstallation aufgehoben")


@router.post("/provisioning/machines/{mac}/delete")
def machine_delete(mac: str, user: str = Depends(web_role("operator")), db: Database = Depends(get_db)):
    require_machine(db, user, mac)
    db.delete_machine(mac)
    db.audit(user, "machine.delete", mac)
    return redirect("/provisioning", msg="Maschine entfernt")


# --------------------------------------------------------------------------
# Benutzer
# --------------------------------------------------------------------------

@router.get("/users", response_class=HTMLResponse)
def users(request: Request, user: str = Depends(web_role("admin")), db: Database = Depends(get_db)):
    return render(request, "users.html", users=db.list_users(), audit=db.list_audit(300),
                  mfa_required_role=db.get_setting("mfa_required_role") or "", now=int(time.time()),
                  EXPIRY_ACTIONS=userexpiry.LABELS, api_tokens=db.list_api_tokens(), locked_ips=db.list_locked_ips(),
                  host_groups=list_groups(db),
                  global_api_token=db.get_setting("global_api_token_disabled") != "1")


@router.post("/users")
def user_create(request: Request, username: str = Form(...), password: str = Form(...), role: str = Form("viewer"),
                email: str = Form(""), expires_action: str = Form(""), expires: str = Form(""),
                user: str = Depends(web_role("admin")), db: Database = Depends(get_db)):
    try:
        username = adminops.create_user(db, user, username, password, role, email,
                                        userexpiry.from_form(expires_action, expires, usertz.of(request)))
    except ValueError as e:
        return redirect("/users", err=str(e))
    return redirect("/users", msg=f"Benutzer {username} angelegt")


@router.post("/users/{username}")
def user_update(request: Request, username: str, role: str = Form(...), email: str = Form(""),
                disabled: str = Form(""), expires_action: str = Form(""), expires: str = Form(""),
                expires_set: str = Form(""),
                password: str = Form(""), host_groups: list[str] = Form([]), groups_set: str = Form(""),
                language: str = Form(""), language_set: str = Form(""),
                user: str = Depends(web_role("admin")), db: Database = Depends(get_db)):
    try:
        adminops.update_user(db, user, username, role, email, bool(disabled), password,
                             host_groups if groups_set else None,   # Formular enthält die Gruppenauswahl
                             userexpiry.KEEP if not expires_set else
                             userexpiry.from_form(expires_action, expires, usertz.of(request)))
        if language_set:                 # leer = Standardsprache, von „nicht mitgeschickt“ zu unterscheiden
            adminops.set_user_language(db, user, username, language)
    except LookupError:
        raise HTTPException(status_code=404, detail="Benutzer nicht gefunden")
    except ValueError as e:
        return redirect("/users", err=str(e))
    return redirect("/users", msg=f"Benutzer {username} gespeichert")


@router.post("/users/{username}/enabled")
def user_enabled(username: str, enabled: str = Form(""), user: str = Depends(web_role("admin")),
                 db: Database = Depends(get_db)):
    """Aus- und wieder einschalten, direkt aus der Liste."""
    try:
        return redirect("/users", msg=adminops.set_user_enabled(db, user, username, enabled == "1"))
    except LookupError:
        raise HTTPException(status_code=404, detail="Benutzer nicht gefunden")
    except ValueError as e:
        return redirect("/users", err=str(e))


@router.post("/users/{username}/delete")
def user_delete(username: str, user: str = Depends(web_role("admin")), db: Database = Depends(get_db)):
    try:
        adminops.delete_user(db, user, username)
    except ValueError as e:
        return redirect("/users", err=str(e))
    return redirect("/users", msg=f"Benutzer {username} gelöscht")


@router.get("/account", response_class=HTMLResponse)
def account(request: Request, user: str = Depends(require_web_user), db: Database = Depends(get_db),
            new_token: str = ""):
    row = db.get_user(user)
    ctx = {"mfa_method": row["mfa_method"], "recovery_left": mfa.recovery_codes_left(db, user),
           "mfa_required": mfa.required_for(db, row["role"]),
           "email_ready": bool(notify.load_config(db)["email"]["enabled"]),
           "api_tokens": db.list_api_tokens(user), "my_role": row["role"], "now": int(time.time()),
           "created_token": new_token}
    from . import appdevices
    pair = appdevices.pairing(request.app.state.settings, base_url(request))
    ctx.update(pairing=pair, pairing_qr=mfa.qr_svg(pair["payload"]),
               devices=[appdevices.describe(db, d) for d in appdevices.list_devices(db, user)])
    if row["totp_pending"]:
        uri = mfa.otpauth_uri(row["totp_pending"], user)
        ctx.update(totp_pending=row["totp_pending"], totp_uri=uri, totp_qr=mfa.qr_svg(uri))
    return render(request, "account.html", **ctx)


@router.post("/account/tokens", response_class=HTMLResponse)
def account_token_create(request: Request, name: str = Form(...), role: str = Form("viewer"), days: int = Form(90),
                         user: str = Depends(require_web_user), db: Database = Depends(get_db)):
    if (current_user(request) or {}).get("mfa_setup_required"):
        return redirect("/account", err="Zuerst die Zwei-Faktor-Anmeldung einrichten")
    try:
        token = adminops.create_personal_token(db, user, name, role, days)
    except ValueError as e:
        return redirect("/account", err=str(e))
    # Token nur dieses eine Mal anzeigen (nicht in die URL)
    return account(request, user, db, new_token=token)


@router.post("/account/tokens/{token_id}/revoke")
def account_token_revoke(token_id: int, user: str = Depends(require_web_user), db: Database = Depends(get_db)):
    if not db.revoke_api_token(token_id, user):
        raise HTTPException(status_code=404)
    db.audit(user, "api_token.revoke", str(token_id))
    return redirect("/account", msg="Token widerrufen")


@router.post("/users/tokens/{token_id}/revoke")
def admin_token_revoke(token_id: int, user: str = Depends(web_role("admin")), db: Database = Depends(get_db)):
    if not db.revoke_api_token(token_id):
        raise HTTPException(status_code=404)
    db.audit(user, "api_token.revoke", f"#{token_id} (Admin)")
    return redirect("/users", msg="Token widerrufen")


@router.post("/users/settings/api-token")
def global_api_token_setting(enabled: str = Form(""), user: str = Depends(web_role("admin")),
                             db: Database = Depends(get_db)):
    adminops.set_global_api_token(db, user, bool(enabled))
    return redirect("/users", msg="Globales API-Token " + ("aktiv" if enabled else "deaktiviert"))


@router.post("/account/2fa/totp/start")
def account_totp_start(user: str = Depends(require_web_user), db: Database = Depends(get_db)):
    if db.get_user(user)["mfa_method"]:
        return redirect("/account", err="Zwei-Faktor-Anmeldung ist schon aktiv – zum Wechseln erst mit Passwort "
                                        "deaktivieren (bzw. von einem Admin zurücksetzen lassen)")
    db.execute("UPDATE users SET totp_pending = ? WHERE username = ?", (mfa.new_totp_secret(), user))
    return redirect("/account", msg="QR-Code mit der Authenticator-App scannen und Code bestätigen")


@router.post("/account/2fa/totp/confirm", response_class=HTMLResponse)
def account_totp_confirm(request: Request, code: str = Form(...), user: str = Depends(require_web_user),
                         db: Database = Depends(get_db)):
    codes = confirm_totp(request, db, user, code)
    if codes is None:
        return redirect("/account", err=TOTP_WRONG)
    return _mfa_done_page(request, "totp", codes)


TOTP_WRONG = "Code passt nicht – Uhrzeit von Server und Handy prüfen"


def confirm_totp(request: Request, db: Database, user: str, code: str) -> list[str] | None:
    """Code der Authenticator-App prüfen und 2FA einschalten; liefert die Wiederherstellungscodes (None = falsch)."""
    row = db.get_user(user)
    counter = mfa.verify_totp(row["totp_pending"] or "", code) if row["totp_pending"] else None
    if counter is None:
        return None
    db.execute("UPDATE users SET mfa_method = 'totp', totp_secret = totp_pending, totp_pending = NULL, "
               "totp_last_counter = ?, mfa_attempts = 0 WHERE username = ?", (counter, user))
    return _finish_mfa_setup(request, db, user, "totp")


@router.post("/account/2fa/email/start")
def account_email_start(request: Request, user: str = Depends(require_web_user), db: Database = Depends(get_db)):
    if db.get_user(user)["mfa_method"]:
        return redirect("/account", err="Zwei-Faktor-Anmeldung ist schon aktiv – zum Wechseln erst mit Passwort "
                                        "deaktivieren (bzw. von einem Admin zurücksetzen lassen)")
    problem = send_mfa_mail(request, db.get_user(user))
    if problem:
        return redirect("/account", err=problem)
    return redirect("/account?email_sent=1", msg="Code wurde per E-Mail verschickt")


@router.post("/account/2fa/email/confirm", response_class=HTMLResponse)
def account_email_confirm(request: Request, code: str = Form(...), user: str = Depends(require_web_user),
                          db: Database = Depends(get_db)):
    codes = confirm_email(request, db, user, code)
    if codes is None:
        return redirect("/account?email_sent=1", err="Code ungültig oder abgelaufen")
    return _mfa_done_page(request, "email", codes)


def confirm_email(request: Request, db: Database, user: str, code: str) -> list[str] | None:
    """Wie confirm_totp, mit dem Code aus der E-Mail."""
    if not mfa.verify_email_code(db, user, code):
        return None
    db.execute("UPDATE users SET mfa_method = 'email', totp_secret = NULL, mfa_attempts = 0 WHERE username = ?",
               (user,))
    return _finish_mfa_setup(request, db, user, "email")


def _finish_mfa_setup(request: Request, db: Database, user: str, method: str) -> list[str]:
    codes = mfa.new_recovery_codes()
    mfa.store_recovery_codes(db, user, codes)
    db.audit(user, "mfa.enable", method)
    request.state.__dict__.pop("user", None)
    return codes


def _mfa_done_page(request: Request, method: str, codes: list[str]) -> HTMLResponse:
    return render(request, "account.html", mfa_method=method, recovery_codes=codes,
                  recovery_left=len(codes), mfa_required=False, email_ready=True,
                  flash="Zwei-Faktor-Anmeldung aktiviert – Wiederherstellungscodes jetzt sicher aufbewahren!")


@router.post("/account/2fa/recovery")
def account_recovery_new(request: Request, password: str = Form(...), user: str = Depends(require_web_user),
                         db: Database = Depends(get_db)):
    if not _confirm_password(db, db.get_user(user), password):
        return redirect("/account", err="Passwort falsch")
    codes = mfa.new_recovery_codes()
    mfa.store_recovery_codes(db, user, codes)
    db.audit(user, "mfa.recovery_regenerated")
    return render(request, "account.html", mfa_method=db.get_user(user)["mfa_method"], recovery_codes=codes,
                  recovery_left=len(codes), mfa_required=False, email_ready=True)


@router.post("/account/2fa/disable")
def account_mfa_disable(password: str = Form(...), user: str = Depends(require_web_user),
                        db: Database = Depends(get_db)):
    row = db.get_user(user)
    if not _confirm_password(db, row, password):
        return redirect("/account", err="Passwort falsch")
    if mfa.required_for(db, row["role"]):
        return redirect("/account", err="Zwei-Faktor-Anmeldung ist für deine Rolle Pflicht")
    db.execute("UPDATE users SET mfa_method = '', totp_secret = NULL, totp_pending = NULL WHERE username = ?", (user,))
    mfa.store_recovery_codes(db, user, [])
    db.audit(user, "mfa.disable")
    return redirect("/account", msg="Zwei-Faktor-Anmeldung deaktiviert")


@router.post("/users/{username}/reset-2fa")
def user_reset_2fa(username: str, user: str = Depends(web_role("admin")), db: Database = Depends(get_db)):
    try:
        adminops.reset_mfa(db, user, username)
    except LookupError:
        raise HTTPException(status_code=404)
    return redirect("/users", msg=f"2FA für {username} zurückgesetzt")


@router.post("/login-blocks/unlock")
def ip_unlock(ip: str = Form(...), user: str = Depends(web_role("admin")), db: Database = Depends(get_db)):
    ip = adminops.unlock_ip(db, user, ip)
    return redirect("/users", msg=f"Adresse {ip} wieder freigegeben")


@router.post("/users/{username}/unlock")
def user_unlock(username: str, user: str = Depends(web_role("admin")), db: Database = Depends(get_db)):
    try:
        adminops.unlock_user(db, user, username)
    except LookupError:
        raise HTTPException(status_code=404)
    return redirect("/users", msg=f"{username} entsperrt")


@router.post("/users/settings/language")
def users_default_language(language: str = Form(...), user: str = Depends(web_role("admin")),
                           db: Database = Depends(get_db)):
    try:
        adminops.set_default_language(db, user, language)
    except ValueError as e:
        return redirect("/users", err=str(e))
    return redirect("/users", msg="Standardsprache gespeichert")


@router.post("/users/settings/mfa")
def users_mfa_policy(required_role: str = Form(""), user: str = Depends(web_role("admin")),
                     db: Database = Depends(get_db)):
    try:
        adminops.set_mfa_policy(db, user, required_role)
    except ValueError as e:
        return redirect("/users", err=str(e))
    return redirect("/users", msg="2FA-Richtlinie gespeichert")


@router.post("/account")
def account_update(request: Request, current_password: str = Form(...), new_password: str = Form(""),
                   email: str = Form(""), user: str = Depends(require_web_user), db: Database = Depends(get_db),
                   settings=Depends(get_settings)):
    try:
        changed = adminops.update_own_account(db, user, current_password, new_password, email,
                                              lambda row, pw: _confirm_password(db, row, pw))
    except ValueError as e:
        return redirect("/account", err=str(e))
    if not changed:
        return redirect("/account", msg="Gespeichert")
    # Neue Session ausstellen (alte sind durch session_gen ungültig)
    row = db.get_user(user)
    resp = redirect("/account", msg="Passwort geändert")
    resp.set_cookie(SESSION_COOKIE, sign_session(f"{user}:{row['session_gen']}", request.app.state.session_secret),
                    httponly=True, samesite="strict", secure=settings.secure_cookies, max_age=12 * 3600)
    return resp


# --------------------------------------------------------------------------
# Benachrichtigungen
# --------------------------------------------------------------------------

# Benachrichtigungs-Dienste: Symbol, kurze Beschreibung, Anleitung (HTML)
CHANNEL_INFO = {
    "email": ("✉", "an Empfängerlisten und Admins über den eigenen Mailserver",
              "SMTP-Server des Unternehmens eintragen (STARTTLS auf 587 oder SSL/TLS auf 465). Absender sollte eine "
              "Adresse sein, die der Mailserver für dieses Konto zulässt."),
    "slack": ("#", "Nachricht in einen Slack-Kanal",
              "In Slack: <em>Apps → Incoming Webhooks → Add to Slack</em>, Kanal wählen, URL hier eintragen."),
    "teams": ("⊞", "Nachricht in einen Kanal von Microsoft Teams",
              "In Teams am Kanal: <em>… → Workflows → „Post to a channel when a webhook request is received“</em> "
              "(bzw. „Bei Empfang einer Webhook-Anforderung im Kanal posten“), URL kopieren. Die alten "
              "Office-365-Connectoren stellt Microsoft ab."),
    "matrix": ("◆", "ein Bot schreibt in einen Matrix-Raum",
               "Eigenes Bot-Konto anlegen, in den Raum einladen und beitreten lassen; Access-Token z. B. in Element "
               "unter <em>Einstellungen → Hilfe &amp; Info → Zugriffstoken</em>. Raum-ID: <em>Raumeinstellungen → "
               "Erweitert</em>."),
    "telegram": ("✈", "ein Bot schreibt in einen Chat oder eine Gruppe",
                 "Bot bei <code>@BotFather</code> anlegen (<code>/newbot</code>), Token eintragen, Bot in die Gruppe "
                 "holen. Chat-ID: eine Nachricht in die Gruppe schreiben und "
                 "<code>https://api.telegram.org/bot&lt;Token&gt;/getUpdates</code> aufrufen. API-Adresse nur bei "
                 "eigenem Bot-API-Server ändern."),
    "ntfy": ("🔔", "Push-Nachricht aufs Handy (ntfy-App)",
             "Thema in der ntfy-App abonnieren. Auf ntfy.sh ist jedes Thema öffentlich – langes, zufälliges Thema "
             "wählen oder eigenen Server mit Zugriffstoken nutzen. Die Priorität richtet sich nach dem schwersten "
             "Ereignis."),
    "sms": ("📱", "SMS über ein beliebiges HTTP-SMS-Gateway (eigener Dienst, Router, Anbieter)",
            "Je Empfänger eine Anfrage nach deiner Vorlage. Platzhalter: <code>{to}</code> (Nummer bzw. Gruppenname), "
            "<code>{text}</code> (Meldung, kurz und ohne Emoji, höchstens 300 Zeichen), <code>{subject}</code>, "
            "<code>{key}</code> (das geheime Feld – nie Schlüssel direkt in Adresse oder Inhalt schreiben). In der "
            "Adresse und in Formular-Inhalten werden sie URL-kodiert, in JSON passend maskiert. Erfolg: HTTP 2xx und "
            "keine Antwort, die mit <code>ERROR</code> beginnt.<br><br>"
            "<strong>Beispiele</strong> – eigenes Gateway mit JSON: Adresse "
            "<code>https://sms.example.org/send</code>, Header <code>Authorization: Bearer {key}</code>, "
            "Inhalt <code>{\"to\": \"{to}\", \"text\": \"{text}\", \"truncate\": true}</code> (für "
            "Empfängergruppen des Gateways <code>\"group\": \"{to}\"</code>). · Teltonika-Router: Methode GET, "
            "Adresse <code>http://192.168.1.1/cgi-bin/sms_send?username=admin&amp;password={key}&amp;number={to}"
            "&amp;text={text}</code>. · Formular-Gateway: Inhalt <code>to={to}&amp;message={text}&amp;apikey={key}</code>. "
            "Ohne eigene Auswahl gehen nur <strong>kritische</strong> Ereignisse per SMS. Mit „Testnachricht senden“ "
            "ausprobieren – Fehlertexte des Gateways stehen im Versandprotokoll."),
    "webhook": ("{ }", "JSON an eine eigene Adresse, optional signiert",
                "POST mit JSON <code>{source, subject, title, text, severity, events: [{kind, severity, level, title, "
                "body, host_id, hostname, host, what, details, ts, time, link}]}</code> – <code>subject</code> und "
                "<code>text</code> wie die E-Mail (Stufe und Maschine zuerst), <code>title</code> = Stufe und Maschine "
                "bzw. Anzahl, <code>time</code> in UTC (ISO 8601). Mit Geheimnis: Header <code>X-Syschecker-Signature: "
                "sha256=&lt;HMAC-SHA256 des Rumpfs&gt;</code>."),
}


def _notify_data(cfg: dict) -> dict:
    """Aktuelle Einstellungen in der Form, die adminops.save_notify erwartet (Geheimnisse leer = unverändert)."""
    e, s = cfg["email"], cfg["slack"]
    data = {"email": {"enabled": e.get("enabled"), "host": e.get("host"), "port": e.get("port"),
                      "security": e.get("security"), "username": e.get("username"), "password": "",
                      "sender": e.get("sender"), "recipients": list(e.get("recipients") or []),
                      "to_admins": e.get("to_admins"), "events": notify.channel_events(cfg, "email")},
            "slack": {"enabled": s.get("enabled"), "webhook_url": "", "events": notify.channel_events(cfg, "slack")},
            "route_mode": cfg.get("route_mode")}
    for ch, fields in notify.CHANNEL_FIELDS.items():
        conf = cfg.get(ch) or {}
        data[ch] = {"enabled": conf.get("enabled"), "events": notify.channel_events(cfg, ch),
                    **{key: "" if secret else (conf.get(key) or "") for key, _, secret, *_ in fields}}
    return data


def _channel_status(cfg: dict, ch: str) -> str:
    if ch == "email":
        ready = bool(cfg["email"].get("host"))
    elif ch == "slack":
        ready = bool(cfg["slack"].get("webhook_url"))
    else:
        ready = not notify.missing(cfg, ch)
    if notify.active(cfg, ch):
        return "aktiv"
    return "eingerichtet, aus" if ready else "nicht eingerichtet"


@router.get("/settings/notifications", response_class=HTMLResponse)
def notify_settings(request: Request, user: str = Depends(web_role("admin")), db: Database = Depends(get_db)):
    cfg = notify.load_config(db)
    from .teams import ROUTE_MODES
    counts = {r["status"]: r["n"] for r in db.query("SELECT status, COUNT(*) AS n FROM notifications "
                                                     "WHERE ts > ? GROUP BY status", (int(time.time()) - 7 * 86400,))}
    return render(request, "settings.html", cfg=cfg, CHANNELS=notify.CHANNELS, CHANNEL_INFO=CHANNEL_INFO,
                  status={ch: _channel_status(cfg, ch) for ch in notify.CHANNELS}, route_modes=ROUTE_MODES,
                  ev_count={ch: sum(1 for v in notify.channel_events(cfg, ch).values() if v) for ch in notify.CHANNELS},
                  n_events=len(notify.EVENTS), log_counts=counts, app_push=_app_push_status(db))


def _app_push_status(db: Database) -> dict:
    from . import apppush
    pcfg = apppush.load(db)
    return {"active": apppush.active(pcfg), "ready": not apppush.missing(pcfg),
            "devices": db.one("SELECT COUNT(*) AS n FROM devices WHERE apns_token != ''")["n"]}


@router.get("/settings/notifications/{channel}", response_class=HTMLResponse)
def notify_channel_page(request: Request, channel: str, user: str = Depends(web_role("admin")),
                        db: Database = Depends(get_db)):
    if channel not in notify.CHANNELS:
        raise HTTPException(status_code=404)
    cfg = notify.load_config(db)
    return render(request, "settings_channel.html", ch=channel, cfg=cfg, conf=cfg.get(channel) or {},
                  label=notify.CHANNELS[channel], info=CHANNEL_INFO[channel], status=_channel_status(cfg, channel),
                  fields=notify.CHANNEL_FIELDS.get(channel, []), events=notify.EVENTS,
                  chosen=notify.channel_events(cfg, channel), chosen_clients=notify.client_events(cfg, channel),
                  CLIENT_EVENTS=notify.CLIENT_EVENTS, CLIENT_ONLY=notify.CLIENT_ONLY, SEVERITY=notify.SEVERITY)


def save_channel(db: Database, user: str, channel: str, form, enabled: bool, events: dict | None, base: str,
                 client_events: dict | None = None) -> None:
    """Felder eines Dienstes aus dem Formular speichern (ValueError bei ungültigen Angaben). ``events`` None = Auswahl
    der Ereignisse bleibt, wie sie ist."""
    cfg = notify.load_config(db)
    data = _notify_data(cfg)
    events = notify.channel_events(cfg, channel) if events is None else events
    if channel == "email":
        data["email"] = {"enabled": enabled, "host": form.get("smtp_host", ""),
                         "port": form.get("smtp_port"), "security": form.get("smtp_security"),
                         "username": form.get("smtp_username", ""), "password": form.get("smtp_password"),
                         "password_clear": form.get("smtp_password_clear") == "1",
                         "sender": form.get("smtp_sender", ""), "recipients": form.getlist("recipients"),
                         "to_admins": form.get("to_admins") == "1", "events": events}
    elif channel == "slack":
        data["slack"] = {"enabled": enabled, "webhook_url": form.get("slack_webhook", ""), "events": events}
    else:
        data[channel] = {"enabled": enabled, "events": events}
        for key, *_ in notify.CHANNEL_FIELDS[channel]:
            data[channel][key] = str(form.get(key) or "")
            data[channel][key + "_clear"] = form.get(key + "_clear") == "1"
    if client_events is not None:
        data[channel]["client_events"] = client_events
    adminops.save_notify(db, user, data, base)


@router.post("/settings/notifications/{channel}")
async def notify_channel_save(request: Request, channel: str, user: str = Depends(web_role("admin")),
                              db: Database = Depends(get_db)):
    """Einen Dienst speichern; die übrigen bleiben, wie sie sind."""
    if channel not in notify.CHANNELS:
        raise HTTPException(status_code=404)
    form = await request.form()
    try:
        save_channel(db, user, channel, form, form.get("enabled") == "1",
                     {k: form.get(f"ev_{k}") == "1" for k in notify.EVENTS}, base_url(request),
                     {k: form.get(f"evc_{k}") == "1" for k in notify.CLIENT_EVENTS} if form.get("with_clients") else None)
    except ValueError as e:
        return redirect(f"/settings/notifications/{channel}", err=str(e))
    return redirect(f"/settings/notifications/{channel}", msg="Gespeichert")


@router.post("/settings/notifications-routing")
async def notify_routing_save(request: Request, user: str = Depends(web_role("admin")),
                              db: Database = Depends(get_db)):
    data = _notify_data(notify.load_config(db))
    data["route_mode"] = (await request.form()).get("route_mode")
    adminops.save_notify(db, user, data, base_url(request))
    return redirect("/settings/notifications", msg="Gespeichert")


@router.get("/settings/notification-events", response_class=HTMLResponse)
def notify_events_page(request: Request, who: str = "", user: str = Depends(web_role("admin")), db: Database = Depends(get_db)):
    cfg = notify.load_config(db)
    who = "clients" if who == "clients" else ""
    events = {k: v for k, v in notify.EVENTS.items() if k in notify.CLIENT_EVENTS} if who else notify.EVENTS
    return render(request, "settings_events.html", cfg=cfg, events=events, who=who, CHANNELS=notify.CHANNELS,
                  chosen={ch: (notify.client_events if who else notify.channel_events)(cfg, ch) for ch in notify.CHANNELS},
                  status={ch: _channel_status(cfg, ch) for ch in notify.CHANNELS})


@router.post("/settings/notification-events")
async def notify_events_save(request: Request, user: str = Depends(web_role("admin")), db: Database = Depends(get_db)):
    form = await request.form()
    data = _notify_data(notify.load_config(db))
    clients_ = form.get("who") == "clients"
    page = "/settings/notification-events" + ("?who=clients" if clients_ else "")
    for ch in notify.CHANNELS:
        data[ch]["client_events" if clients_ else "events"] = {
            k: form.get(f"ev_{ch}_{k}") == "1" for k in (notify.CLIENT_EVENTS if clients_ else notify.EVENTS)}
    try:
        adminops.save_notify(db, user, data, base_url(request))
    except ValueError as e:
        return redirect(page, err=str(e))
    return redirect(page, msg="Gespeichert")


@router.get("/notifications", response_class=HTMLResponse)
def notification_log(request: Request, status: str = "", user: str = Depends(web_role("admin")),
                     db: Database = Depends(get_db)):
    """Versandprotokoll: was wann über welchen Weg verschickt wurde (oder warum nicht)."""
    sql, args = "SELECT * FROM notifications", ()
    if status in ("sent", "failed", "pending", "skipped"):
        sql, args = sql + " WHERE status = ?", (status,)
    return render(request, "notifications_log.html", log=db.query(sql + " ORDER BY id DESC LIMIT 300", args),
                  status=status, SEVERITY_LABEL={"critical": "kritisch", "warning": "Warnung", "info": "Info",
                                                 "ok": "ok"})


@router.post("/settings/notifications")
async def notify_settings_save(request: Request, user: str = Depends(web_role("admin")),
                               db: Database = Depends(get_db)):
    form = await request.form()
    # je Kanal eigene Auswahl; event_<k> (ohne Kanal) gilt für beide
    data = {
        "email": {"enabled": form.get("email_enabled") == "1", "host": form.get("smtp_host", ""),
                  "port": form.get("smtp_port"), "security": form.get("smtp_security"),
                  "username": form.get("smtp_username", ""), "password": form.get("smtp_password"),
                  "password_clear": form.get("smtp_password_clear") == "1", "sender": form.get("smtp_sender", ""),
                  "recipients": str(form.get("recipients", "")), "to_admins": form.get("to_admins") == "1",
                  "events": {k: form.get(f"ev_email_{k}") == "1" or form.get(f"event_{k}") == "1"
                             for k in notify.EVENTS}},
        "slack": {"enabled": form.get("slack_enabled") == "1", "webhook_url": form.get("slack_webhook", ""),
                  "events": {k: form.get(f"ev_slack_{k}") == "1" or form.get(f"event_{k}") == "1"
                             for k in notify.EVENTS}},
        "route_mode": form.get("route_mode"),
    }
    for ch, fields in notify.CHANNEL_FIELDS.items():
        data[ch] = {"enabled": form.get(f"{ch}_enabled") == "1",
                    "events": {k: form.get(f"ev_{ch}_{k}") == "1" for k in notify.EVENTS}}
        for key, *_ in fields:
            data[ch][key] = str(form.get(f"{ch}_{key}") or "")
            data[ch][key + "_clear"] = form.get(f"{ch}_{key}_clear") == "1"
    try:
        adminops.save_notify(db, user, data, base_url(request))
    except ValueError as e:
        return redirect("/settings/notifications", err=str(e))
    return redirect("/settings/notifications", msg="Gespeichert")


@router.post("/settings/notifications/{channel}/test")
def notify_test(request: Request, channel: str, user: str = Depends(web_role("admin"))):
    back = f"/settings/notifications/{channel}" if channel in notify.CHANNELS else "/settings/notifications"
    try:
        request.app.state.notifier.send_test(channel)
    except Exception as e:  # noqa: BLE001 - Fehler dem Admin anzeigen
        return redirect(back, err=f"Test fehlgeschlagen: {e}")
    return redirect(back, msg=f"Testnachricht über {notify.CHANNELS.get(channel, channel)} verschickt")


# --------------------------------------------------------------------------
# Registrierungs-Tokens
# --------------------------------------------------------------------------

def _ca_fingerprint(settings) -> str:
    import base64
    import hashlib
    pem = settings.ca_pem()
    if not pem:
        return ""
    body = "".join(line for line in pem.splitlines() if line and "CERTIFICATE" not in line)
    try:
        der = base64.b64decode(body)
    except ValueError:
        return ""
    digest = hashlib.sha256(der).hexdigest().upper()
    return ":".join(digest[i:i + 2] for i in range(0, len(digest), 2))


@router.post("/provisioning/tokens/rotate")
def token_rotate(user: str = Depends(web_role("admin")), db: Database = Depends(get_db)):
    if db.get_setting("enroll_token_from_env"):
        return redirect("/provisioning", err="Token ist per SYSCHECKER_ENROLL_TOKEN festgelegt – dort ändern")
    enrollment.rotate_global(db, user)
    return redirect("/provisioning", msg="Neues Registrierungs-Token erzeugt. Bereits angebundene Hosts laufen "
                                         "weiter; ISOs, Proxmox-Snippets und PXE-Konfiguration neu erzeugen.")


@router.post("/provisioning/tokens/global")
def token_global(enabled: str = Form(""), user: str = Depends(web_role("admin")), db: Database = Depends(get_db)):
    adminops.set_global_enroll(db, user, bool(enabled))
    return redirect("/provisioning", msg="Gespeichert")


@router.post("/provisioning/tokens", response_class=HTMLResponse)
def token_create(request: Request, label: str = Form(""), profile: str = Form(""), uses: int = Form(1),
                 hours: int = Form(24), user: str = Depends(web_role("admin")), db: Database = Depends(get_db)):
    if profile and not db.get_profile(profile):
        return redirect("/provisioning", err="Profil existiert nicht")
    token = enrollment.create(db, label.strip(), profile or None, uses, hours, user)
    url = base_url(request)
    command = adminops.install_command(url, token, profile)
    return render(request, "token_created.html", token=token, command=command, uses=uses, hours=hours,
                  label=label, ca=bool(request.app.state.settings.ca_pem()), base=url)


@router.post("/provisioning/tokens/{token_id}/revoke")
def token_revoke(token_id: int, user: str = Depends(web_role("admin")), db: Database = Depends(get_db)):
    enrollment.revoke(db, token_id, user)
    return redirect("/provisioning", msg="Token widerrufen")
