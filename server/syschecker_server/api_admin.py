"""REST-API: Verwaltung und Einstellungen (Benutzer, Tokens, Benachrichtigungen, Provisionierung, Backup,
LDAP/SSO, Log-Weiterleitung, Grenzwerte, Server-Adresse, Windows).

Geheimnisse (Passwörter, Tokens, Webhooks, Schlüssel) liefern GET-Abfragen nie aus – nur als „…_set“: true/false.
Beim Schreiben gilt wie in den Web-Formularen: leeres/fehlendes Geheimnis = unverändert. Einstellungen werden
per PUT teilweise geändert (nicht genannte Felder bleiben, wie sie sind).
"""

from __future__ import annotations

import json

from fastapi import APIRouter, Body, Depends, HTTPException, Request
from fastapi.responses import FileResponse

from . import (adminops, auth_ext, backup, baseline, enrollment, eol, forward, health, i18n, mfa, notify, offsite, vulns,
               userexpiry, usertz, web_server, windows)
from .db import ROLES, Database
from .deps import api_role, api_user, get_db, get_settings
from .provisioning import base_url, default_profile_name

router = APIRouter(prefix="/api/v1", tags=["admin"])
ADMIN = api_role("admin")

USER_FIELDS = ("username", "role", "email", "disabled", "created_at", "last_login", "mfa_method", "failed_logins",
               "locked_until", "host_groups", "source", "language", "expires_at", "expires_action")


# --------------------------------------------------------------------------
# Hilfsfunktionen
# --------------------------------------------------------------------------

def _bad(e: Exception, status: int = 400) -> HTTPException:
    """ValueError -> 400, adminops.Conflict -> 409 (oder fester Status)."""
    if isinstance(e, adminops.Conflict) and status == 400:
        status = 409
    return HTTPException(status_code=status, detail=str(e))


def _mask(cfg: dict, secrets) -> dict:
    """Konfiguration ohne Geheimnisse; statt des Werts nur „<name>_set“."""
    out = {k: v for k, v in cfg.items() if k not in secrets}
    out.update({f"{k}_set": bool(cfg.get(k)) for k in secrets})
    return out


def _merged(current: dict, body: dict, secrets) -> dict:
    """Bisherige Einstellung + Änderungen aus dem Request. Geheimnisse nur, wenn als Text mitgeschickt."""
    if not isinstance(body, dict):
        raise HTTPException(status_code=400, detail="JSON-Objekt erwartet")
    out = {k: v for k, v in current.items() if k not in secrets}
    for k, v in body.items():
        if k in secrets and not isinstance(v, str):
            continue
        out[k] = v
    return out


def _bool(body: dict, key: str, default: bool) -> bool:
    v = body.get(key, default)
    if not isinstance(v, bool):
        raise HTTPException(status_code=400, detail=f"{key}: true oder false erwartet")
    return v


def _str(body: dict, key: str, default: str = "") -> str:
    v = body.get(key, default)
    if v is None:
        return ""
    if not isinstance(v, (str, int, float)) or isinstance(v, bool):
        raise HTTPException(status_code=400, detail=f"{key}: Text erwartet")
    return str(v)


def _int(body: dict, key: str, default: int) -> int:
    v = body.get(key, default)
    try:
        if isinstance(v, bool):
            raise ValueError
        return int(v)
    except (TypeError, ValueError):
        raise HTTPException(status_code=400, detail=f"{key}: Zahl erwartet") from None


def _user_out(row: dict) -> dict:
    out = {k: row.get(k) for k in USER_FIELDS}
    out["disabled"] = bool(out["disabled"])
    out["source"] = out["source"] or "local"
    out["host_groups"] = [g for g in (out["host_groups"] or "").split(",") if g]
    return out


def _user_or_404(db: Database, username: str) -> dict:
    row = db.get_user(username)
    if not row:
        raise HTTPException(status_code=404, detail="Benutzer nicht gefunden")
    return row


def _own_account(db: Database, ident: dict) -> dict:
    row = db.get_user(ident["username"])
    if not row:
        raise HTTPException(status_code=400, detail="Das globale API-Token gehört zu keinem Benutzerkonto – "
                                                    "persönliches Token oder Anmeldung verwenden")
    return row


# --------------------------------------------------------------------------
# Benutzer
# --------------------------------------------------------------------------

@router.get("/users")
def users_list(user: str = Depends(ADMIN), db: Database = Depends(get_db)):
    return [_user_out(u) for u in db.list_users()]


@router.post("/users", status_code=201)
def users_create(body: dict = Body(...), user: str = Depends(ADMIN), db: Database = Depends(get_db)):
    """username, password, role, email; optional Ablauf: expires_at (Unix-Sekunden) und expires_action (disable =
    deaktivieren, Vorgabe, oder delete = löschen)."""
    try:
        name = adminops.create_user(db, user, _str(body, "username"), _str(body, "password"), _str(body, "role", "viewer"),
                                    _str(body, "email"), userexpiry.from_api(body))
    except ValueError as e:
        raise _bad(e)
    return _user_out(db.get_user(name))


@router.get("/users/{username}")
def users_get(username: str, user: str = Depends(ADMIN), db: Database = Depends(get_db)):
    return _user_out(_user_or_404(db, username))


@router.patch("/users/{username}")
def users_update(username: str, body: dict = Body(...), user: str = Depends(ADMIN), db: Database = Depends(get_db)):
    """Rolle, E-Mail, gesperrt (disabled), neues Passwort, Hostgruppen, Sprache (de, en oder leer = Standard des
    Servers), Ablauf (expires_at in Unix-Sekunden, null = nie; expires_action: disable oder delete) – nicht genannte
    Felder bleiben."""
    row = _user_or_404(db, username)
    groups = body.get("host_groups")
    if groups is not None and (not isinstance(groups, list) or not all(isinstance(g, str) for g in groups)):
        raise HTTPException(status_code=400, detail="host_groups: Liste von Gruppennamen erwartet")
    role = _str(body, "role", row["role"])
    disabled = _bool(body, "disabled", bool(row["disabled"]))
    try:
        adminops.update_user(db, user, username, role, _str(body, "email", row["email"] or ""), disabled,
                             _str(body, "password"), groups, userexpiry.from_api(body, row))
        if "language" in body:
            adminops.set_user_language(db, user, username, _str(body, "language"))
    except ValueError as e:
        raise _bad(e)
    return _user_out(db.get_user(username))


@router.delete("/users/{username}")
def users_delete(username: str, user: str = Depends(ADMIN), db: Database = Depends(get_db)):
    _user_or_404(db, username)
    try:
        adminops.delete_user(db, user, username)
    except ValueError as e:
        raise _bad(e)
    return {"ok": True, "deleted": username}


@router.post("/users/{username}/reset-2fa")
def users_reset_mfa(username: str, user: str = Depends(ADMIN), db: Database = Depends(get_db)):
    try:
        adminops.reset_mfa(db, user, username)
    except LookupError as e:
        raise _bad(e, 404)
    return {"ok": True}


@router.post("/users/{username}/unlock")
def users_unlock(username: str, user: str = Depends(ADMIN), db: Database = Depends(get_db)):
    try:
        adminops.unlock_user(db, user, username)
    except LookupError as e:
        raise _bad(e, 404)
    return {"ok": True}


@router.get("/login-blocks")
def login_blocks(user: str = Depends(ADMIN), db: Database = Depends(get_db)):
    """Wegen Fehlversuchen gesperrte Adressen."""
    return db.list_locked_ips()


@router.post("/login-blocks/unlock")
def login_blocks_unlock(body: dict = Body(...), user: str = Depends(ADMIN), db: Database = Depends(get_db)):
    ip = _str(body, "ip").strip()
    if not ip:
        raise HTTPException(status_code=400, detail="ip fehlt")
    return {"ok": True, "ip": adminops.unlock_ip(db, user, ip)}


@router.get("/settings/users")
def user_settings(user: str = Depends(ADMIN), db: Database = Depends(get_db)):
    """2FA-Pflicht ab Rolle, globales API-Token an/aus und Standardsprache des Servers (de/en – für Konten ohne
    eigene Wahl, Benachrichtigungen an Kanäle und Dateien für Maschinen)."""
    from .i18n import default_language
    return {"mfa_required_role": db.get_setting("mfa_required_role") or "",
            "global_api_token_enabled": db.get_setting("global_api_token_disabled") != "1", "roles": ROLES,
            "default_language": default_language(db)}


@router.put("/settings/users")
def user_settings_save(body: dict = Body(...), user: str = Depends(ADMIN), db: Database = Depends(get_db)):
    try:
        if "mfa_required_role" in body:
            adminops.set_mfa_policy(db, user, _str(body, "mfa_required_role"))
        if "default_language" in body:
            adminops.set_default_language(db, user, _str(body, "default_language"))
    except ValueError as e:
        raise _bad(e)
    if "global_api_token_enabled" in body:
        adminops.set_global_api_token(db, user, _bool(body, "global_api_token_enabled", True))
    return user_settings(user, db)


# --------------------------------------------------------------------------
# Persönliche API-Tokens und eigenes Konto
# --------------------------------------------------------------------------

@router.get("/tokens")
def tokens_all(user: str = Depends(ADMIN), db: Database = Depends(get_db)):
    """Alle persönlichen API-Tokens (ohne Token-Wert)."""
    return db.list_api_tokens()


@router.delete("/tokens/{token_id}")
def tokens_revoke_any(token_id: int, user: str = Depends(ADMIN), db: Database = Depends(get_db)):
    if not db.revoke_api_token(token_id):
        raise HTTPException(status_code=404, detail="Token nicht gefunden")
    db.audit(user, "api_token.revoke", f"#{token_id} (Admin)")
    return {"ok": True}


@router.get("/account")
def account_get(request: Request, ident: dict = Depends(api_user), db: Database = Depends(get_db)):
    """Eigenes Konto. `timezone`: eingestellte Zeitzone ("" = automatisch: Browser bzw. Gerät),
    `effective_timezone`: für diese Anfrage gültige (Konto → Browser-Cookie → Server)."""
    row = _own_account(db, ident)
    return {"username": row["username"], "role": row["role"], "effective_role": ident["role"],
            "email": row["email"], "source": row.get("source") or "local", "mfa_method": row["mfa_method"] or "",
            "theme": row.get("theme") or "", "language": row.get("language") or "",
            "effective_language": i18n.user_language(db, row), "timezone": row.get("timezone") or "",
            "effective_timezone": getattr(usertz.of(request), "key", "UTC"), "mfa_required": mfa.required_for(db, row["role"]), "recovery_codes_left": mfa.recovery_codes_left(
                db, row["username"]), "created_at": row["created_at"], "last_login": row["last_login"]}


@router.patch("/account")
def account_update(body: dict = Body(...), ident: dict = Depends(api_user), db: Database = Depends(get_db)):
    """E-Mail und Passwort ändern; braucht immer das aktuelle Passwort. Ein neues Passwort beendet alle Sessions
    (persönliche API-Tokens bleiben gültig). `theme` (Design: "", "light", "dark") und `language` (Sprache für
    Weboberfläche, E-Mails und Downloads: "de", "en" oder "" = Standard des Servers) gehen ohne Passwort, ebenso
    `timezone` (IANA-Name wie "Europe/Berlin" für MEZ/MESZ oder "" = automatisch)."""
    from .web import THEMES, _confirm_password
    row = _own_account(db, ident)
    if "theme" in body:                                   # Design: '' (System), light, dark – ohne Passwort
        if body["theme"] not in THEMES:
            raise HTTPException(status_code=400, detail="theme: \"\", \"light\" oder \"dark\"")
        db.execute("UPDATE users SET theme = ? WHERE username = ?", (body["theme"], row["username"]))
    if "language" in body:                                # Sprache – ohne Passwort
        try:
            adminops.set_user_language(db, row["username"], row["username"], _str(body, "language"))
        except ValueError as e:
            raise _bad(e)
    if "timezone" in body:                                # Zeitzone für die Anzeige – ohne Passwort
        tz = _str(body, "timezone").strip()
        if tz and not usertz.valid(tz):
            raise HTTPException(status_code=400, detail=f"Unbekannte Zeitzone: {tz} (z. B. Europe/Berlin)")
        db.update_user(row["username"], timezone=tz)
        body = dict(body, timezone=tz)
    if any(k in body for k in ("theme", "language", "timezone")) and not any(k in body for k in ("new_password", "email")):
        out = {"ok": True, "password_changed": False}
        out.update({k: body[k] for k in ("theme", "language", "timezone") if k in body})
        return out
    try:
        changed = adminops.update_own_account(db, row["username"], _str(body, "current_password"),
                                              _str(body, "new_password"), _str(body, "email", row["email"] or ""),
                                              lambda r, pw: _confirm_password(db, r, pw))
    except ValueError as e:
        raise _bad(e)
    return {"ok": True, "password_changed": changed}


# --------------------------------------------------------------------------
# Zwei-Faktor-Anmeldung des eigenen Kontos (wie Mein Konto im Web)
# --------------------------------------------------------------------------

def _mfa_status(db: Database, row: dict) -> dict:
    from . import mfa
    return {"method": row["mfa_method"] or "", "required": mfa.required_for(db, row["role"]),
            "recovery_codes_left": mfa.recovery_codes_left(db, row["username"]),
            "totp_pending": bool(row.get("totp_pending")),
            "email_available": bool(notify.load_config(db)["email"]["enabled"]) and bool(row["email"]),
            "source": row.get("source") or "local"}


def _mfa_user(db: Database, ident: dict) -> dict:
    row = _own_account(db, ident)
    if (row.get("source") or "local") == "oidc":
        raise HTTPException(status_code=400, detail="SSO-Konten: der zweite Faktor liegt beim Identity Provider")
    return row


@router.get("/account/2fa")
def account_mfa(ident: dict = Depends(api_user), db: Database = Depends(get_db)):
    """Stand der eigenen Zwei-Faktor-Anmeldung: method ("", totp, email), Pflicht für die Rolle, Wiederherstellungscodes."""
    return _mfa_status(db, _own_account(db, ident))


@router.post("/account/2fa/totp/start")
def account_mfa_totp_start(ident: dict = Depends(api_user), db: Database = Depends(get_db)):
    """Authenticator-App einrichten, Schritt 1: neues Geheimnis → {"secret", "otpauth_uri"} (als QR-Code anzeigen bzw.
    in der Authenticator-App öffnen). Danach mit einem Code bestätigen."""
    from . import mfa
    row = _mfa_user(db, ident)
    if row["mfa_method"]:
        raise HTTPException(status_code=409, detail="Zwei-Faktor-Anmeldung ist schon aktiv – zum Wechseln erst "
                                                    "deaktivieren (bzw. von einem Admin zurücksetzen lassen)")
    secret = mfa.new_totp_secret()
    db.execute("UPDATE users SET totp_pending = ? WHERE username = ?", (secret, row["username"]))
    return {"secret": secret, "otpauth_uri": mfa.otpauth_uri(secret, row["username"])}


def _mfa_enabled(db: Database, username: str, method: str) -> dict:
    from . import mfa
    codes = mfa.new_recovery_codes()
    mfa.store_recovery_codes(db, username, codes)
    db.audit(username, "mfa.enable", f"{method} (API)")
    return {"method": method, "recovery_codes": codes}


@router.post("/account/2fa/totp/confirm")
def account_mfa_totp_confirm(body: dict = Body(...), ident: dict = Depends(api_user), db: Database = Depends(get_db)):
    """Schritt 2: {"code"} aus der Authenticator-App → aktiv; liefert die Wiederherstellungscodes (nur jetzt)."""
    from . import mfa
    row = _mfa_user(db, ident)
    counter = mfa.verify_totp(row["totp_pending"] or "", _str(body, "code")) if row["totp_pending"] else None
    if counter is None:
        raise HTTPException(status_code=400, detail="Code passt nicht – Uhrzeit von Server und Handy prüfen")
    db.execute("UPDATE users SET mfa_method = 'totp', totp_secret = totp_pending, totp_pending = NULL, "
               "totp_last_counter = ?, mfa_attempts = 0 WHERE username = ?", (counter, row["username"]))
    return _mfa_enabled(db, row["username"], "totp")


@router.post("/account/2fa/email/start")
def account_mfa_email_start(request: Request, ident: dict = Depends(api_user), db: Database = Depends(get_db)):
    """Code per E-Mail einrichten, Schritt 1: Code an die hinterlegte Adresse schicken."""
    from .web import send_mfa_mail
    row = _mfa_user(db, ident)
    if row["mfa_method"]:
        raise HTTPException(status_code=409, detail="Zwei-Faktor-Anmeldung ist schon aktiv")
    problem = send_mfa_mail(request, row)
    if problem:
        raise HTTPException(status_code=400, detail=problem)
    return {"ok": True}


@router.post("/account/2fa/email/confirm")
def account_mfa_email_confirm(body: dict = Body(...), ident: dict = Depends(api_user), db: Database = Depends(get_db)):
    """Schritt 2: {"code"} aus der E-Mail → aktiv; liefert die Wiederherstellungscodes (nur jetzt)."""
    from . import mfa
    row = _mfa_user(db, ident)
    if not mfa.verify_email_code(db, row["username"], _str(body, "code")):
        raise HTTPException(status_code=400, detail="Code ungültig oder abgelaufen")
    db.execute("UPDATE users SET mfa_method = 'email', totp_secret = NULL, mfa_attempts = 0 WHERE username = ?",
               (row["username"],))
    return _mfa_enabled(db, row["username"], "email")


@router.post("/account/2fa/recovery-codes")
def account_mfa_recovery(body: dict = Body(...), ident: dict = Depends(api_user), db: Database = Depends(get_db)):
    """Neue Wiederherstellungscodes ({"password"}); die alten verlieren ihre Gültigkeit."""
    from . import mfa
    from .web import _confirm_password
    row = _mfa_user(db, ident)
    if not row["mfa_method"]:
        raise HTTPException(status_code=400, detail="Zwei-Faktor-Anmeldung ist nicht aktiv")
    if not _confirm_password(db, row, _str(body, "password")):
        raise HTTPException(status_code=403, detail="Passwort falsch")
    codes = mfa.new_recovery_codes()
    mfa.store_recovery_codes(db, row["username"], codes)
    db.audit(row["username"], "mfa.recovery_regenerated", "API")
    return {"recovery_codes": codes}


@router.post("/account/2fa/disable")
def account_mfa_disable(body: dict = Body(...), ident: dict = Depends(api_user), db: Database = Depends(get_db)):
    """Zwei-Faktor-Anmeldung ausschalten ({"password"}) – nicht, wenn sie für die Rolle Pflicht ist."""
    from . import mfa
    from .web import _confirm_password
    row = _mfa_user(db, ident)
    if not _confirm_password(db, row, _str(body, "password")):
        raise HTTPException(status_code=403, detail="Passwort falsch")
    if mfa.required_for(db, row["role"]):
        raise HTTPException(status_code=400, detail="Zwei-Faktor-Anmeldung ist für deine Rolle Pflicht")
    db.execute("UPDATE users SET mfa_method = '', totp_secret = NULL, totp_pending = NULL WHERE username = ?",
               (row["username"],))
    mfa.store_recovery_codes(db, row["username"], [])
    db.audit(row["username"], "mfa.disable", "API")
    return {"ok": True}


@router.get("/account/tokens")
def account_tokens(ident: dict = Depends(api_user), db: Database = Depends(get_db)):
    return db.list_api_tokens(_own_account(db, ident)["username"])


@router.post("/account/tokens", status_code=201)
def account_token_create(body: dict = Body(...), ident: dict = Depends(api_user), db: Database = Depends(get_db)):
    """Neues persönliches Token – der Wert steht nur in dieser Antwort. Höchstens die eigene (bzw. die Rolle des
    aufrufenden Tokens) und nie länger gültig als das aufrufende Token."""
    row = _own_account(db, ident)
    max_expires = None
    if ident.get("token_id"):
        cur = db.one("SELECT expires_at FROM api_tokens WHERE id = ?", (ident["token_id"],))
        max_expires = cur["expires_at"] if cur else None
    try:
        token = adminops.create_personal_token(db, row["username"], _str(body, "name"), _str(body, "role", "viewer"),
                                               _int(body, "days", 90), max_role=ident["role"], max_expires=max_expires)
    except ValueError as e:
        raise _bad(e)
    info = next(t for t in db.list_api_tokens(row["username"]) if t["prefix"] == token[:10])
    return {**info, "token": token}


@router.delete("/account/tokens/{token_id}")
def account_token_revoke(token_id: int, ident: dict = Depends(api_user), db: Database = Depends(get_db)):
    row = _own_account(db, ident)
    if not db.revoke_api_token(token_id, row["username"]):
        raise HTTPException(status_code=404, detail="Token nicht gefunden")
    db.audit(row["username"], "api_token.revoke", str(token_id))
    return {"ok": True}


# --------------------------------------------------------------------------
# Benachrichtigungen
# --------------------------------------------------------------------------

@router.get("/settings/notify")
def notify_get(user: str = Depends(ADMIN), db: Database = Depends(get_db)):
    from .teams import ROUTE_MODES
    return {**adminops.notify_masked(notify.load_config(db)), "events_available": {k: v[0] for k, v in
                                                                                   notify.EVENTS.items()},
            "channels": i18n.labels(notify.CHANNELS), "route_modes": i18n.labels(ROUTE_MODES)}


@router.put("/settings/notify")
def notify_save(request: Request, body: dict = Body(...), user: str = Depends(ADMIN), db: Database = Depends(get_db)):
    """Teiländerung, z. B. {"email": {"enabled": true, "host": "smtp.firma.lan", "password": "…",
    "events": {"offline": true}}, "slack": {"webhook_url": "https://hooks…"}, "route_mode": "both"}.
    Je Kanal gilt events für Server und Allgemeines, client_events für Meldungen von Clients (ohne eigene Auswahl wie
    events), z. B. {"email": {"client_events": {"disk_full": false}}}.
    Weitere Kanäle: teams (webhook_url), matrix (homeserver, room_id, access_token), telegram (bot_token, chat_id,
    api_url), ntfy (server, topic, token), webhook (url, secret) – je mit enabled und events. Einschalten geht erst,
    wenn die Pflichtfelder gesetzt sind; Geheimnisse werden nie zurückgegeben (<feld>_set)."""
    cfg = notify.load_config(db)
    data: dict = {"route_mode": body.get("route_mode", cfg.get("route_mode") or "both")}
    channels = [("email", ("password",)), ("slack", ("webhook_url",))] + [
        (ch, tuple(f[0] for f in fields if f[2])) for ch, fields in notify.CHANNEL_FIELDS.items()]
    for channel, secrets in channels:
        new = body.get(channel) or {}
        if not isinstance(new, dict) or not isinstance(new.get("events") or {}, dict) \
                or not isinstance(new.get("client_events") or {}, dict):
            raise HTTPException(status_code=400, detail=f"{channel}: JSON-Objekt erwartet")
        merged = _merged({k: v for k, v in cfg[channel].items() if k != "events"},
                         {k: v for k, v in new.items() if k != "events"}, secrets)
        merged["events"] = {**notify.channel_events(cfg, channel), **(new.get("events") or {})}
        if new.get("client_events"):
            merged["client_events"] = {**notify.client_events(cfg, channel), **new["client_events"]}
        else:
            merged.pop("client_events", None)              # nicht genannt: gespeicherte Auswahl bleibt
        data[channel] = merged
    try:
        adminops.save_notify(db, user, data, base_url(request))
    except ValueError as e:
        raise _bad(e)
    return notify_get(user, db)


@router.post("/settings/notify/test/{channel}")
def notify_test(request: Request, channel: str, user: str = Depends(ADMIN), db: Database = Depends(get_db)):
    if channel not in notify.CHANNELS:
        raise HTTPException(status_code=404, detail="Kanal: " + ", ".join(notify.CHANNELS))
    try:
        request.app.state.notifier.send_test(channel)
    except Exception as e:  # noqa: BLE001 - Fehler an den Aufrufer
        raise HTTPException(status_code=502, detail=f"Test fehlgeschlagen: {e}")
    db.audit(user, "settings.notify_test", channel)
    return {"ok": True, "message": f"Testnachricht über {channel} verschickt"}


@router.get("/notifications")
def notifications(limit: int = 100, user: str = Depends(ADMIN), db: Database = Depends(get_db)):
    """Versandprotokoll der Benachrichtigungen (neueste zuerst)."""
    return db.query("SELECT * FROM notifications ORDER BY id DESC LIMIT ?", (max(1, min(limit, 1000)),))


# --------------------------------------------------------------------------
# Provisionierung: Einstellungen, Registrierungs-Tokens, Freigabe neuer Hosts
# --------------------------------------------------------------------------

@router.get("/settings/provisioning")
def provisioning_get(request: Request, user: str = Depends(ADMIN), db: Database = Depends(get_db),
                     settings=Depends(get_settings)):
    from .web import _ca_fingerprint
    return {"default_profile": default_profile_name(db),
            "pxe_unknown_action": db.get_setting("pxe_unknown_action") or "menu",
            "global_enroll_enabled": enrollment.global_enroll_enabled(db),
            "enroll_token_set": bool(db.get_setting("enroll_token")),
            "enroll_token_from_env": bool(db.get_setting("enroll_token_from_env")),
            "host_approval": enrollment.approval_required(db), "server_url": base_url(request),
            "provisioning_url": settings.provisioning_url, "require_https": settings.require_https,
            "ca_fingerprint": _ca_fingerprint(settings), "profiles": [p["name"] for p in db.list_profiles()]}


@router.put("/settings/provisioning")
def provisioning_save(request: Request, body: dict = Body(...), user: str = Depends(ADMIN),
                      db: Database = Depends(get_db), settings=Depends(get_settings)):
    """default_profile, pxe_unknown_action (menu|install), global_enroll_enabled, host_approval."""
    profile = _str(body, "default_profile", default_profile_name(db))
    if profile and not db.get_profile(profile):
        raise HTTPException(status_code=400, detail="Profil existiert nicht")
    pxe = _str(body, "pxe_unknown_action", db.get_setting("pxe_unknown_action") or "menu")
    if pxe not in ("menu", "install"):
        raise HTTPException(status_code=400, detail="pxe_unknown_action: menu oder install")
    global_enroll = _bool(body, "global_enroll_enabled", enrollment.global_enroll_enabled(db))
    approval = _bool(body, "host_approval", enrollment.approval_required(db))
    if "default_profile" in body or "pxe_unknown_action" in body:
        adminops.set_provisioning(db, profile, pxe)
        db.audit(user, "provisioning.settings", f"Standardprofil {profile or '–'}, unbekannte PXE-Rechner: {pxe}")
    if "global_enroll_enabled" in body:
        adminops.set_global_enroll(db, user, global_enroll)
    if "host_approval" in body:
        adminops.set_host_approval(db, user, approval)
    return provisioning_get(request, user, db, settings)


@router.get("/provisioning/tokens")
def enroll_tokens(user: str = Depends(ADMIN), db: Database = Depends(get_db)):
    """Einmal-Registrierungstokens (ohne Token-Wert)."""
    return enrollment.list_tokens(db)


@router.post("/provisioning/tokens", status_code=201)
def enroll_token_create(request: Request, body: dict = Body(default={}), user: str = Depends(ADMIN),
                        db: Database = Depends(get_db)):
    """Einmal-Token (label, profile, uses, hours) – der Wert steht nur in dieser Antwort."""
    profile = _str(body, "profile").strip()
    if profile and not db.get_profile(profile):
        raise HTTPException(status_code=400, detail="Profil existiert nicht")
    label, uses, hours = _str(body, "label").strip(), _int(body, "uses", 1), _int(body, "hours", 24)
    token = enrollment.create(db, label, profile or None, uses, hours, user)
    row = db.query("SELECT id, uses_left, expires_at FROM enroll_tokens ORDER BY id DESC LIMIT 1")[0]
    return {"id": row["id"], "token": token, "label": label, "profile": profile, "uses": row["uses_left"],
            "expires_at": row["expires_at"], "command": adminops.install_command(base_url(request), token, profile)}


@router.delete("/provisioning/tokens/{token_id}")
def enroll_token_revoke(token_id: int, user: str = Depends(ADMIN), db: Database = Depends(get_db)):
    if not db.one("SELECT id FROM enroll_tokens WHERE id = ?", (token_id,)):
        raise HTTPException(status_code=404, detail="Token nicht gefunden")
    enrollment.revoke(db, token_id, user)
    return {"ok": True}


@router.post("/provisioning/tokens/rotate")
def enroll_token_rotate(user: str = Depends(ADMIN), db: Database = Depends(get_db)):
    """Neues globales Registrierungs-Token (bereits angebundene Hosts laufen weiter)."""
    if db.get_setting("enroll_token_from_env"):
        raise HTTPException(status_code=409, detail="Token ist per SYSCHECKER_ENROLL_TOKEN festgelegt – dort ändern")
    return {"token": enrollment.rotate_global(db, user)}


@router.post("/provisioning/tokens/global/reveal")
def enroll_token_reveal(user: str = Depends(ADMIN), db: Database = Depends(get_db)):
    """Globales Registrierungs-Token anzeigen (wie für Admins auf der Provisionierungs-Seite; wird protokolliert)."""
    db.audit(user, "enroll_token.reveal", "globales Registrierungs-Token per API abgerufen")
    return {"token": db.get_setting("enroll_token") or "", "enabled": enrollment.global_enroll_enabled(db)}


@router.get("/pending")
def pending_list(user: str = Depends(ADMIN), db: Database = Depends(get_db)):
    """Registrierungen, die auf Freigabe warten."""
    return [{k: v for k, v in p.items() if k != "token_hash"} for p in db.list_pending()]


@router.post("/pending/{pid}/{action}")
def pending_decide(pid: str, action: str, user: str = Depends(ADMIN), db: Database = Depends(get_db)):
    """action: approve | reject"""
    try:
        host_id, hostname = adminops.pending_action(db, user, pid, action)
    except LookupError as e:
        raise _bad(e, 404)
    return {"ok": True, "action": action, "hostname": hostname, "host_id": host_id}


# --------------------------------------------------------------------------
# Server-Backup
# --------------------------------------------------------------------------

@router.get("/settings/backup")
def backup_get(user: str = Depends(ADMIN), db: Database = Depends(get_db), settings=Depends(get_settings)):
    import os
    cfg = backup.config(db)
    return {"enabled": cfg["enabled"] == "1", "time": cfg["time"], "keep_days": int(cfg["keep_days"]),
            "encrypt": cfg["encrypt"], "encrypt_modes": i18n.labels(backup.ENCRYPT_MODES),
            "passphrase_set": bool(db.get_setting("backup_passphrase")),
            "passphrase_env": bool(os.environ.get("SYSCHECKER_BACKUP_PASSPHRASE")),
            "last": int(db.get_setting("backup_last") or 0), "last_result": db.get_setting("backup_last_result") or "",
            "directory": str(backup.backup_dir(settings))}


@router.put("/settings/backup")
def backup_save(body: dict = Body(...), user: str = Depends(ADMIN), db: Database = Depends(get_db),
                settings=Depends(get_settings)):
    """enabled, time (HH:MM), keep_days, encrypt (off|offsite|all), passphrase (leer = unverändert)."""
    cfg = backup.config(db)
    phrase = _str(body, "passphrase")
    try:
        adminops.save_backup_settings(db, user, _bool(body, "enabled", cfg["enabled"] == "1"),
                                      _str(body, "time", cfg["time"]), _int(body, "keep_days", int(cfg["keep_days"])),
                                      _str(body, "encrypt", cfg["encrypt"]), phrase, phrase)
    except ValueError as e:
        raise _bad(e)
    return backup_get(user, db, settings)


@router.get("/backups")
def backups_list(user: str = Depends(ADMIN), settings=Depends(get_settings)):
    return backup.list_backups(settings)


@router.post("/backups", status_code=201)
def backups_create(user: str = Depends(ADMIN), db: Database = Depends(get_db), settings=Depends(get_settings)):
    """Backup sofort erstellen (inkl. Kopie an den zweiten Ort, falls eingerichtet)."""
    try:
        info = adminops.run_backup(db, settings, user)
    except adminops.BACKUP_ERRORS as e:
        raise HTTPException(status_code=500, detail=f"Backup fehlgeschlagen: {e}")
    return info


@router.get("/backups/{name}")
def backups_download(name: str, user: str = Depends(ADMIN), db: Database = Depends(get_db),
                     settings=Depends(get_settings)):
    path = backup.path_for(settings, name)
    if not path:
        raise HTTPException(status_code=404, detail="Backup nicht gefunden")
    db.audit(user, "backup.download", name)
    return FileResponse(path, media_type="application/gzip", filename=name)


@router.delete("/backups/{name}")
def backups_delete(name: str, user: str = Depends(ADMIN), db: Database = Depends(get_db),
                   settings=Depends(get_settings)):
    path = backup.path_for(settings, name)
    if not path:
        raise HTTPException(status_code=404, detail="Backup nicht gefunden")
    path.unlink()
    db.audit(user, "backup.delete", name)
    return {"ok": True, "deleted": name}


@router.get("/settings/backup/offsite")
def offsite_get(user: str = Depends(ADMIN), db: Database = Depends(get_db)):
    return {**_mask(offsite.config(db), offsite.SECRETS), "types": i18n.labels(offsite.TYPES),
            "last": int(db.get_setting("offsite_last") or 0), "last_result": db.get_setting("offsite_last_result") or ""}


@router.put("/settings/backup/offsite")
def offsite_save(body: dict = Body(...), user: str = Depends(ADMIN), db: Database = Depends(get_db)):
    """Kopie am zweiten Ort (dir|sftp|smb|s3). sftp_key, smb_password, s3_secret_key: leer = unverändert."""
    try:
        cfg = offsite.save_config(db, _merged(offsite.config(db), body, offsite.SECRETS))
    except ValueError as e:
        raise _bad(e)
    db.audit(user, "backup.offsite", f"{cfg['type']} {'an' if cfg['enabled'] else 'aus'}")
    return offsite_get(user, db)


@router.post("/settings/backup/offsite/{action}")
def offsite_run(action: str, user: str = Depends(ADMIN), db: Database = Depends(get_db),
                settings=Depends(get_settings)):
    """keyscan (SFTP-Server-Schlüssel übernehmen) | test | copy_latest"""
    if action not in ("keyscan", "test", "copy_latest"):
        raise HTTPException(status_code=404, detail="Aktion: keyscan, test oder copy_latest")
    try:
        ok, text = adminops.offsite_action(db, settings, action)
    except (offsite.OffsiteError, OSError) as e:
        raise _bad(e, 502)
    db.audit(user, "backup.offsite_" + action, text[:200])
    if not ok:
        raise HTTPException(status_code=409 if text == "Noch kein Backup vorhanden" else 502, detail=text)
    return {"ok": True, "message": text}


# --------------------------------------------------------------------------
# LDAP / SSO
# --------------------------------------------------------------------------

@router.get("/settings/auth")
def auth_get(request: Request, user: str = Depends(ADMIN), db: Database = Depends(get_db),
             settings=Depends(get_settings)):
    from .web_auth import _redirect_uri
    counts = db.query("SELECT source, COUNT(*) AS n FROM users GROUP BY source")
    return {**_mask(auth_ext.config(db), auth_ext.SECRETS), "redirect_uri": _redirect_uri(request, settings),
            "user_counts": {(r["source"] or "local"): r["n"] for r in counts}, "presets": sorted(auth_ext.PRESETS)}


@router.put("/settings/auth")
def auth_save(request: Request, body: dict = Body(...), user: str = Depends(ADMIN), db: Database = Depends(get_db),
              settings=Depends(get_settings)):
    """LDAP/SSO; ldap_bind_password und oidc_client_secret: leer = unverändert, „…_clear“: true löscht."""
    try:
        cfg = auth_ext.save_config(db, _merged(auth_ext.config(db), body, auth_ext.SECRETS))
    except ValueError as e:
        raise _bad(e)
    db.audit(user, "auth.config", f"LDAP {'an' if cfg['ldap_enabled'] else 'aus'}, "
                                  f"SSO {'an' if cfg['oidc_enabled'] else 'aus'}")
    return auth_get(request, user, db, settings)


@router.post("/settings/auth/test")
def auth_test(request: Request, body: dict = Body(...), user: str = Depends(ADMIN), db: Database = Depends(get_db),
              settings=Depends(get_settings)):
    """what: ldap (optional username/password einer Testanmeldung) | oidc (Discovery)."""
    from .web_auth import _redirect_uri
    what = _str(body, "what")
    if what not in ("ldap", "oidc"):
        raise HTTPException(status_code=400, detail="what: ldap oder oidc")
    ok, lines = adminops.auth_test(auth_ext.config(db), what, _str(body, "username"), _str(body, "password"),
                                   _redirect_uri(request, settings))
    db.audit(user, "auth.test", f"{what}: {'ok' if ok else 'Fehler'}")
    return {"ok": ok, "lines": lines}


# --------------------------------------------------------------------------
# Log-Weiterleitung (Syslog, Splunk HEC, HTTP/SIEM)
# --------------------------------------------------------------------------

@router.get("/settings/forward")
def forward_get(user: str = Depends(ADMIN), db: Database = Depends(get_db)):
    try:
        status = json.loads(db.get_setting("forward_status") or "{}")
    except ValueError:
        status = {}
    return {**_mask(forward.config(db), forward.SECRETS), "status": status, "pending": forward.pending(db),
            "facilities": i18n.labels(forward.FACILITIES), "server": forward.server_name()}


@router.put("/settings/forward")
def forward_save(body: dict = Body(...), user: str = Depends(ADMIN), db: Database = Depends(get_db)):
    """splunk_token und http_header_value: leer = unverändert, „…_clear“: true löscht."""
    try:
        cfg = forward.save_config(db, _merged(forward.config(db), body, forward.SECRETS))
    except ValueError as e:
        raise _bad(e)
    db.audit(user, "forward.config", ", ".join(f"{t} {'an' if cfg[f'{t}_enabled'] else 'aus'}"
                                               for t in forward.TARGETS))
    return forward_get(user, db)


@router.post("/settings/forward/test/{target}")
def forward_test(target: str, user: str = Depends(ADMIN), db: Database = Depends(get_db)):
    if target not in forward.TARGETS:
        raise HTTPException(status_code=404, detail="Unbekanntes Ziel")
    try:
        msg = forward.test(db, target)
    except forward.ForwardError as e:
        raise HTTPException(status_code=502, detail=f"Test fehlgeschlagen: {e}")
    db.audit(user, "forward.test", target)
    return {"ok": True, "message": msg}


@router.post("/settings/forward/fingerprint/{target}")
def forward_fingerprint(target: str, user: str = Depends(ADMIN), db: Database = Depends(get_db)):
    """Zertifikats-Fingerprint des Ziels abrufen und fest hinterlegen (bitte mit dem Server vergleichen)."""
    try:
        fp = adminops.forward_fingerprint(db, user, target)
    except ValueError as e:
        raise _bad(e, 404)
    except OSError as e:
        raise HTTPException(status_code=502, detail=f"Fingerprint nicht abrufbar: {e}")
    return {"ok": True, "fingerprint": fp}


# --------------------------------------------------------------------------
# Grenzwerte, Betriebssystem-Ende, Grundcheck, Sicherheitslücken
# --------------------------------------------------------------------------

@router.get("/settings/health")
def health_get(user: str = Depends(ADMIN), db: Database = Depends(get_db)):
    ignores = db.query("SELECT i.*, h.hostname FROM health_ignores i JOIN hosts h ON h.id = i.host_id "
                       "ORDER BY h.hostname COLLATE NOCASE, i.key")
    return {"config": health.config(db), "ignores": ignores}


@router.put("/settings/health")
def health_save(body: dict = Body(...), user: str = Depends(ADMIN), db: Database = Depends(get_db)):
    """Grenzwerte (Teiländerung); danach werden alle Hosts neu bewertet."""
    try:
        cfg = health.save_config(db, _merged(health.config(db), body, ()))
    except ValueError as e:
        raise _bad(e)
    health.reevaluate_all(db)
    db.audit(user, "health.config", json.dumps(cfg)[:500])
    return health_get(user, db)


@router.get("/settings/eol")
def eol_get(user: str = Depends(ADMIN), db: Database = Depends(get_db)):
    return {"sync_enabled": (db.get_setting("eol_sync") or "1") == "1",
            "last_sync": int(db.get_setting("eol_last_sync") or 0), "sync_error": db.get_setting("eol_sync_error") or "",
            "overrides": json.loads(db.get_setting("eol_overrides") or "{}"), "systems": adminops.eol_rows(db)}


@router.put("/settings/eol")
def eol_save(body: dict = Body(...), user: str = Depends(ADMIN), db: Database = Depends(get_db)):
    """overrides: {"ubuntu 20.04": "2030-04-30"} (oder Text wie im Formular), sync_enabled: bool."""
    if "overrides" in body:
        raw = body["overrides"]
        if isinstance(raw, dict):
            raw = "\n".join(f"{k} = {v}" for k, v in raw.items())
        try:
            overrides = adminops.parse_eol_overrides(str(raw or ""))
        except ValueError as e:
            raise _bad(e)
        db.set_setting("eol_overrides", json.dumps(overrides))
    if "sync_enabled" in body:
        db.set_setting("eol_sync", "1" if _bool(body, "sync_enabled", True) else "0")
    health.reevaluate_all(db)
    db.audit(user, "eol.settings", (db.get_setting("eol_overrides") or "{}")[:300])
    return eol_get(user, db)


@router.post("/settings/eol/sync")
def eol_sync(user: str = Depends(ADMIN), db: Database = Depends(get_db)):
    """Supportende-Daten jetzt von endoflife.date holen."""
    try:
        count = eol.sync(db)
    except Exception as e:  # noqa: BLE001
        raise HTTPException(status_code=502, detail=f"Abgleich fehlgeschlagen: {e}")
    health.reevaluate_all(db)
    db.audit(user, "eol.sync", f"{count} Einträge")
    return {"ok": True, "entries": count}


@router.get("/settings/baseline")
def baseline_get(user: str = Depends(ADMIN), db: Database = Depends(get_db)):
    off = baseline.disabled(db)
    return {"checks": [{"id": cid, "title": c[0], "weight": c[1], "enabled": cid not in off}
                       for cid, c in baseline.ALL_CHECKS.items()], "disabled": sorted(off)}


@router.put("/settings/baseline")
def baseline_save(body: dict = Body(...), user: str = Depends(ADMIN), db: Database = Depends(get_db)):
    """{"disabled": [Prüfungen]} oder {"enabled": [Prüfungen]}; danach werden alle Hosts neu bewertet."""
    key = "disabled" if "disabled" in body else "enabled"
    ids = body.get(key)
    if not isinstance(ids, list) or not all(isinstance(c, str) for c in ids):
        raise HTTPException(status_code=400, detail="disabled oder enabled: Liste von Prüfungen erwartet")
    unknown = [c for c in ids if c not in baseline.ALL_CHECKS]
    if unknown:
        raise HTTPException(status_code=400, detail=f"Unbekannte Prüfung: {', '.join(unknown)}")
    enabled = set(baseline.ALL_CHECKS) - set(ids) if key == "disabled" else set(ids)
    adminops.set_baseline_disabled(db, user, enabled)
    return baseline_get(user, db)


@router.get("/settings/vulns")
def vulns_settings_get(user: str = Depends(ADMIN), db: Database = Depends(get_db), settings=Depends(get_settings)):
    cfg = vulns.config(db, settings)
    return {"enabled": cfg["enabled"] == "1", "url": cfg["url"], "url_custom": db.get_setting("vuln_url") or ""}


@router.put("/settings/vulns")
def vulns_settings_save(body: dict = Body(...), user: str = Depends(ADMIN), db: Database = Depends(get_db),
                        settings=Depends(get_settings)):
    """enabled, url (leer = Standardquelle)."""
    try:
        adminops.save_vuln_settings(db, user, _bool(body, "enabled", vulns.config(db)["enabled"] == "1"),
                                    _str(body, "url", db.get_setting("vuln_url") or ""))
    except ValueError as e:
        raise _bad(e)
    return vulns_settings_get(user, db, settings)


@router.post("/vulns/sync", status_code=202)
def vulns_sync(request: Request, user: str = Depends(api_role("operator")), db: Database = Depends(get_db),
               settings=Depends(get_settings)):
    """Abgleich der Sicherheitsmeldungen im Hintergrund starten."""
    started = vulns.start_background(db, settings, request.app.state.notifier)
    db.audit(user, "vulns.sync", "")
    return {"started": started, "running": vulns.running(db)}


@router.get("/vulns")
def vulns_list(host: str = "", severity: str = "", user: str = Depends(api_role("viewer")),
               db: Database = Depends(get_db), settings=Depends(get_settings)):
    """Bekannte Sicherheitslücken mit betroffenen Hosts (optional ?host=<id>&severity=high)."""
    hosts = db.list_hosts()
    return {"advisories": adminops.vuln_advisories(db, host, severity),
            "uncovered_hosts": [{"id": h["id"], "hostname": h["hostname"]} for h in hosts
                                if not vulns.covered(h)],
            "sync": db.query("SELECT * FROM vuln_sync ORDER BY bucket"), "running": vulns.running(db),
            "known": db.one("SELECT COUNT(*) AS n FROM vuln_advisories")["n"],
            "enabled": vulns.config(db, settings)["enabled"] == "1"}


@router.get("/vulns/{advisory_id}")
def vulns_detail(advisory_id: str, user: str = Depends(api_role("viewer")), db: Database = Depends(get_db)):
    adv = db.one("SELECT * FROM vuln_advisories WHERE id = ?", (advisory_id,))
    if not adv:
        raise HTTPException(status_code=404, detail="Sicherheitsmeldung nicht gefunden")
    hits = db.query("SELECT v.*, h.hostname FROM vuln_hits v JOIN hosts h ON h.id = v.host_id "
                    "WHERE v.advisory_id = ? ORDER BY h.hostname, v.package", (advisory_id,))
    return {**adv, "hits": hits}


# --------------------------------------------------------------------------
# Server-Adresse / Umzug
# --------------------------------------------------------------------------

@router.get("/settings/server")
def server_get(user: str = Depends(ADMIN), db: Database = Depends(get_db), settings=Depends(get_settings)):
    return web_server.overview(db, settings)


@router.put("/settings/server")
def server_save(body: dict = Body(...), user: str = Depends(ADMIN), db: Database = Depends(get_db),
                settings=Depends(get_settings)):
    """Neue Adresse übernehmen ({"url": …}); ist sie vom Server aus nicht erreichbar, nur mit "force": true."""
    try:
        url = web_server.check_url(_str(body, "url"), settings)
    except ValueError as e:
        raise _bad(e)
    problem = web_server.probe(url)
    if problem and not _bool(body, "force", False):
        raise HTTPException(status_code=409, detail=web_server.unreachable_message(url, problem))
    web_server.set_url(db, settings, user, url)
    return {"ok": True, "url": url, "reachable": not problem, "problem": problem}


@router.post("/settings/server/test")
def server_test(body: dict = Body(...), user: str = Depends(ADMIN), settings=Depends(get_settings)):
    try:
        url = web_server.check_url(_str(body, "url"), settings)
    except ValueError as e:
        raise _bad(e)
    problem = web_server.probe(url)
    return {"url": url, "reachable": not problem, "problem": problem}


@router.post("/settings/server/reset")
def server_reset(user: str = Depends(ADMIN), db: Database = Depends(get_db), settings=Depends(get_settings)):
    """Zurück auf SYSCHECKER_PUBLIC_URL (Agents werden nicht umgestellt)."""
    return {"ok": True, "url": web_server.reset_url(db, settings, user)}


# --------------------------------------------------------------------------
# Windows (Domäne, Voreinstellungen)
# --------------------------------------------------------------------------

@router.get("/settings/windows")
def windows_get(user: str = Depends(ADMIN), db: Database = Depends(get_db)):
    return {**_mask(windows.config(db), ("join_password",)), "editions": i18n.labels(windows.EDITIONS),
            "domain_ready": windows.domain_ready(windows.config(db))}


@router.put("/settings/windows")
def windows_save(body: dict = Body(...), user: str = Depends(ADMIN), db: Database = Depends(get_db)):
    """join_password: leer = unverändert, join_password_clear: true löscht."""
    try:
        cfg = windows.save_config(db, _merged(windows.config(db), body, ("join_password",)))
    except windows.WindowsError as e:
        raise _bad(e)
    db.audit(user, "windows.settings", f"Domäne {cfg['domain'] or '–'}, Konto {cfg['join_user'] or '–'}")
    return windows_get(user, db)



# --------------------------------------------------------------------------
# syschecker selbst aktualisieren (Updater auf dem syschecker-Host, siehe selfupdate.py)
# --------------------------------------------------------------------------

@router.get("/system/update")
def system_update_status(user: str = Depends(api_role("admin")), db: Database = Depends(get_db)):
    """Installierte Version, neuere Releases mit Changelog, ob der Updater läuft, Zustand eines Updates."""
    from . import selfupdate
    return selfupdate.status(db)


@router.post("/system/update")
def system_update_request(body: dict = Body(...), user: str = Depends(api_role("admin")),
                          db: Database = Depends(get_db)):
    """Update auf ein neueres Release anfordern: {"version": "0.14.0"}. Der Updater holt es innerhalb einer Minute ab
    (Datenbank sichern, Tag auschecken, neu starten, prüfen – bei einem Fehler zurück auf die vorige Version).
    Laufen gerade Sicherungen, Wiederherstellungen oder Umzüge, wartet es, bis sie fertig sind (``waiting_for``);
    ``{"force": true}`` startet trotzdem sofort."""
    from . import selfupdate
    try:
        selfupdate.request_update(db, str(body.get("version") or ""), user, force=bool(body.get("force")))
    except ValueError as e:
        raise _bad(e)
    return selfupdate.status(db)


@router.put("/system/update/signers")
def system_update_signers(body: dict = Body(...), user: str = Depends(api_role("admin")),
                          db: Database = Depends(get_db)):
    """Release-Schlüssel hinterlegen: {"keys": "ssh-ed25519 AAAA…"} (öffentliche SSH-Schlüssel, je Zeile einer). Der
    Updater übernimmt sie beim nächsten Lauf und installiert danach nur noch damit signierte Releases. Hat der Host
    schon Schlüssel, ändert sie nur ``tools/install-updater.sh --signer`` auf dem Host (``signature_state``:
    ``mismatch``)."""
    from . import selfupdate
    try:
        selfupdate.set_signers(db, str(body.get("keys") or ""), user)
    except ValueError as e:
        raise _bad(e)
    return selfupdate.status(db)


@router.post("/system/updater-token")
def system_updater_token(user: str = Depends(api_role("admin")), db: Database = Depends(get_db)):
    """Neues Token für den Updater (ersetzt ein altes) – nur einmal im Klartext; für tools/install-updater.sh."""
    from . import selfupdate
    token = selfupdate.new_token(db)
    db.audit(user, "system.updater_token", "neu erzeugt")
    return {"token": token}


def _updater(request: Request, db: Database = Depends(get_db)) -> bool:
    from . import selfupdate
    auth = request.headers.get("authorization", "")
    if not (auth.lower().startswith("bearer ") and selfupdate.check_token(db, auth[7:].strip())):
        raise HTTPException(status_code=401, detail="Updater-Token ungültig")
    return True


@router.get("/updater/poll", tags=["updater"])
def updater_poll(ok: bool = Depends(_updater), db: Database = Depends(get_db)):
    """Für den Updater: ist ein Update angefordert? -> {"update": "0.14.0" | null, "current": "0.13.0"}
    (mit ``signers``, wenn Release-Schlüssel hinterlegt sind)"""
    from . import selfupdate
    return selfupdate.poll(db)


@router.post("/updater/status", tags=["updater"])
def updater_status(request: Request, body: dict = Body(...), ok: bool = Depends(_updater),
                   db: Database = Depends(get_db)):
    """Für den Updater: Modus, verfügbare Releases mit Changelog und Fortschritt eines Updates
    ({"state": "running" | "ok" | "failed" | "rolled_back", "target", "message", "log"})."""
    from . import selfupdate
    selfupdate.report(db, body, getattr(request.app.state, "notifier", None))
    return {"ok": True}


@router.post("/updater/backup", tags=["updater"])
def updater_backup(request: Request, ok: bool = Depends(_updater), db: Database = Depends(get_db)):
    """Für den Updater: vor dem Update die Datenbank sichern (wie Verwaltung → Sicherung)."""
    try:
        info = backup.create_backup(db, request.app.state.settings, reason="vor syschecker-Update", by="Updater")
    except Exception as e:  # noqa: BLE001
        raise HTTPException(status_code=500, detail=f"Sicherung fehlgeschlagen: {e}")
    return {"ok": True, "name": info.get("name") if isinstance(info, dict) else str(info)}
