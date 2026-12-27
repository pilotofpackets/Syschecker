"""Verwaltung und Einstellungen: gemeinsame Logik für Web-Oberfläche und REST-API.

Die Funktionen prüfen Eingaben, speichern und schreiben das Audit-Log. Fehler melden sie als ValueError (Eingabe
ungültig / nicht erlaubt) bzw. LookupError (Objekt unbekannt); Web und API übersetzen das in Meldung bzw. 400/404.
"""

from __future__ import annotations

import json
import re
import sqlite3
import time
import urllib.parse

from . import auth_ext, backup, baseline, eol, forward, mfa, notify, offsite, userexpiry, vulns
from .db import ROLES, Database, has_role
from .scheduling import parse_time
from .security import hash_password

USERNAME_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{1,31}$")
RESERVED_USERS = ("api", "agent", "system", "scheduler")     # interne Kennungen (z. B. globales API-Token = „api“)
MIN_PASSWORD = 10


class Conflict(ValueError):
    """Aktion widerspricht dem aktuellen Zustand (z. B. letzter Admin, eigenes Konto) – API: 409."""


# --------------------------------------------------------------------------
# Benutzer
# --------------------------------------------------------------------------

def check_password(password: str) -> str | None:
    if len(password) < MIN_PASSWORD:
        return f"Passwort muss mindestens {MIN_PASSWORD} Zeichen lang sein"
    return None


def guard_last_admin(db: Database, target: str, new_role: str | None = None, disabling: bool = False) -> str | None:
    row = db.get_user(target)
    if row and row["role"] == "admin" and not row["disabled"] \
            and (disabling or (new_role is not None and new_role != "admin")):
        if not db.other_admins(target):
            return "Der letzte aktive Admin kann nicht herabgestuft, deaktiviert oder gelöscht werden"
        if not row.get("expires_at") and not db.other_admins(target, permanent=True):
            return userexpiry.LAST_ADMIN
    return None


def create_user(db: Database, actor: str, username: str, password: str, role: str, email: str = "",
                expiry: tuple[int | None, str] = (None, "")) -> str:
    """expiry: (Zeitpunkt, disable|delete), siehe userexpiry.py."""
    username = username.strip().lower()
    if not USERNAME_RE.match(username):
        raise ValueError("Ungültiger Benutzername (a-z, 0-9, . _ -, 2–32 Zeichen)")
    if username in RESERVED_USERS:
        raise ValueError(f"„{username}“ ist reserviert")
    if db.get_user(username):
        raise Conflict("Benutzer existiert bereits")
    if role not in ROLES:
        raise ValueError("Unbekannte Rolle")
    problem = check_password(password)
    if problem:
        raise ValueError(problem)
    expiry = userexpiry.check(expiry)
    db.create_user(username, hash_password(password), role, email.strip())
    userexpiry.store(db, username, expiry)
    db.audit(actor, "user.create", f"{username} ({role}){userexpiry.describe(db, expiry)}")
    return username


def update_user(db: Database, actor: str, username: str, role: str, email: str, disabled: bool,
                password: str = "", host_groups: list[str] | None = None, expiry=None) -> None:
    """host_groups=None lässt die Hostgruppen unverändert, expiry=None (userexpiry.KEEP) das Ablaufdatum."""
    target = db.get_user(username)
    if not target:
        raise LookupError("Benutzer nicht gefunden")
    groups_set = host_groups is not None
    if (target.get("source") or "local") != "local":
        # Rolle, Hostgruppen und Passwort kommen aus dem Verzeichnis (bei jeder Anmeldung neu)
        role, password, groups_set = target["role"], "", False
    if role not in ROLES:
        raise ValueError("Unbekannte Rolle")
    if username == actor and (role != target["role"] or disabled):
        # nie selbst aussperren: eigene Rolle nicht herabstufen, eigenes Konto nicht deaktivieren
        raise Conflict("Deine eigene Rolle kannst du nicht ändern und dein eigenes Konto nicht "
                       "deaktivieren – das muss ein anderer Admin machen")
    problem = guard_last_admin(db, username, new_role=role, disabling=bool(disabled))
    if problem:
        raise Conflict(problem)
    if password:
        problem = check_password(password)
        if problem:
            raise ValueError(problem)
    old_expiry, expiry = userexpiry.of(target), userexpiry.for_update(db, actor, target, role, bool(disabled), expiry)
    db.update_user(username, role=role, email=email.strip(), disabled=bool(disabled),
                   password_hash=hash_password(password) if password else None)
    host_groups = host_groups or []
    if groups_set:                       # Gruppenauswahl mitgeschickt
        from .groups import list_groups
        known = {g["name"] for g in list_groups(db)}
        db.execute("UPDATE users SET host_groups = ? WHERE username = ?",
                   (",".join(g for g in host_groups if g in known), username))
    userexpiry.store(db, username, expiry)
    db.audit(actor, "user.update", f"{username}: Rolle {role}{', deaktiviert' if disabled else ''}"
                                   f"{userexpiry.describe(db, expiry, True) if expiry != old_expiry else ''}"
                                   f"{', Passwort gesetzt' if password else ''}"
                                   f"{', Gruppen ' + ','.join(host_groups) if groups_set else ''}")


def set_user_enabled(db: Database, actor: str, username: str, enabled: bool) -> str:
    """Konto aus- und wieder einschalten; alles andere (Rolle, Gruppen, 2FA, Tokens, Geräte) bleibt erhalten.
    Einschalten entfernt ein überschrittenes Ablaufdatum – sonst wäre das Konto sofort wieder gesperrt."""
    row = db.get_user(username)
    if not row:
        raise LookupError("Benutzer nicht gefunden")
    if not enabled:
        if username == actor:
            raise Conflict("Dein eigenes Konto kannst du nicht deaktivieren – das muss ein anderer Admin machen")
        problem = guard_last_admin(db, username, disabling=True)
        if problem:
            raise Conflict(problem)
    expired = enabled and bool(row["expires_at"]) and row["expires_at"] <= time.time()
    if expired:
        userexpiry.clear_past(db, username)
    if bool(row["disabled"]) == enabled:
        db.update_user(username, disabled=not enabled)
        db.audit(actor, "user.enable" if enabled else "user.disable", username)
    if not enabled:
        return f"{username} ist deaktiviert – Anmeldung, Tokens und App sind gesperrt"
    return f"{username} ist wieder aktiv" + (" – das abgelaufene Datum ist entfernt" if expired else "")


def delete_user(db: Database, actor: str, username: str) -> None:
    if username == actor:
        raise Conflict("Du kannst dich nicht selbst löschen")
    problem = guard_last_admin(db, username, disabling=True)
    if problem:
        raise Conflict(problem)
    db.delete_user(username)
    db.audit(actor, "user.delete", username)


def reset_mfa(db: Database, actor: str, username: str) -> None:
    if not db.get_user(username):
        raise LookupError("Benutzer nicht gefunden")
    db.execute("UPDATE users SET mfa_method = '', totp_secret = NULL, totp_pending = NULL, mfa_attempts = 0, "
               "session_gen = session_gen + 1 WHERE username = ?", (username,))
    mfa.store_recovery_codes(db, username, [])
    db.audit(actor, "mfa.reset", username)


def unlock_user(db: Database, actor: str, username: str) -> None:
    if not db.get_user(username):
        raise LookupError("Benutzer nicht gefunden")
    db.unlock_user(username)
    db.audit(actor, "user.unlock", username)


def unlock_ip(db: Database, actor: str, ip: str) -> str:
    ip = ip.strip()[:64]
    db.unlock_ip(ip)
    db.audit(actor, "login.ip_unlock", ip)
    return ip


def set_mfa_policy(db: Database, actor: str, required_role: str) -> None:
    if required_role not in ("", *ROLES):
        raise ValueError("Unbekannte Rolle")
    db.set_setting("mfa_required_role", required_role)
    db.audit(actor, "mfa.policy", required_role or "keine Pflicht")


def set_default_language(db: Database, actor: str, language: str) -> None:
    """Standardsprache des Servers: für Konten ohne eigene Wahl, Benachrichtigungen an Kanäle, Anmeldeseite."""
    from .i18n import LANGS
    if language not in LANGS:
        raise ValueError("Sprache: de oder en")
    db.set_setting("language", language)
    db.audit(actor, "settings.language", language)


def set_user_language(db: Database, actor: str, username: str, language: str) -> None:
    """Sprache eines Kontos: de, en oder leer (= Standardsprache des Servers)."""
    from .i18n import LANGS
    if language not in ("", *LANGS):
        raise ValueError("Sprache: de, en oder leer (Standard des Servers)")
    if not db.get_user(username):
        raise LookupError("Benutzer nicht gefunden")
    db.update_user(username, language=language)
    if actor != username:
        db.audit(actor, "user.language", f"{username}: {language or 'Standard'}")


def set_global_api_token(db: Database, actor: str, enabled: bool) -> None:
    db.set_setting("global_api_token_disabled", "0" if enabled else "1")
    db.audit(actor, "api_token.global", "an" if enabled else "aus")


def create_personal_token(db: Database, username: str, name: str, role: str, days: int,
                          max_role: str | None = None, max_expires: int | None = None) -> str:
    """Persönliches API-Token. Höchstens die eigene Rolle (bzw. `max_role`, z. B. die des aufrufenden Tokens)."""
    row = db.get_user(username)
    if not row:
        raise LookupError("Benutzer nicht gefunden")
    name = name.strip()[:60]
    if not name:
        raise ValueError("Bezeichnung fehlt")
    if role not in ROLES or not has_role(row["role"], role) or (max_role and not has_role(max_role, role)):
        raise ValueError("Ein Token kann höchstens die eigene Rolle haben")
    days = max(1, min(days, 365))
    expires = int(time.time()) + days * 86400
    if max_expires:
        expires = min(expires, max_expires)
    token = db.create_api_token(username, name, role, expires)
    db.audit(username, "api_token.create", f"{name} ({role}, {days} Tage)")
    return token


def update_own_account(db: Database, username: str, current_password: str, new_password: str, email: str,
                       confirm) -> bool:
    """Eigenes Konto: E-Mail und (lokal) Passwort. `confirm(row, password)` prüft das aktuelle Passwort.
    Liefert True, wenn das Passwort geändert wurde (alle Sessions sind dann ungültig)."""
    row = db.get_user(username)
    if not row:
        raise LookupError("Benutzer nicht gefunden")
    if not confirm(row, current_password):
        raise ValueError("Aktuelles Passwort ist falsch")
    db.update_user(username, email=email.strip())
    if not new_password or (row.get("source") or "local") != "local":
        return False
    problem = check_password(new_password)
    if problem:
        raise ValueError(problem)
    db.update_user(username, password_hash=hash_password(new_password))
    db.audit(username, "user.password", "eigenes Passwort geändert")
    return True


# --------------------------------------------------------------------------
# Benachrichtigungen
# --------------------------------------------------------------------------

def notify_masked(cfg: dict) -> dict:
    """Benachrichtigungs-Einstellungen ohne Geheimnisse (SMTP-Passwort, Slack-Webhook)."""
    email = {k: v for k, v in cfg["email"].items() if k not in ("password", "events")}
    email["password_set"] = bool(cfg["email"].get("password"))
    email["events"] = notify.channel_events(cfg, "email")
    email["client_events"] = notify.client_events(cfg, "email")
    slack = {k: v for k, v in cfg["slack"].items() if k not in ("webhook_url", "events")}
    slack["webhook_url_set"] = bool(cfg["slack"].get("webhook_url"))
    slack["events"] = notify.channel_events(cfg, "slack")
    slack["client_events"] = notify.client_events(cfg, "slack")
    out = {"email": email, "slack": slack, "route_mode": cfg.get("route_mode") or "both",
           "public_url": cfg.get("public_url") or ""}
    for ch, fields in notify.CHANNEL_FIELDS.items():
        conf = cfg.get(ch) or {}
        item = {"enabled": bool(conf.get("enabled")), "configured": not notify.missing(cfg, ch),
                "active": notify.active(cfg, ch), "events": notify.channel_events(cfg, ch),
                "client_events": notify.client_events(cfg, ch)}
        for key, _, secret, _, _ in fields:
            if secret:
                item[key + "_set"] = bool(conf.get(key))
            else:
                item[key] = conf.get(key) or ""
        out[ch] = item
    return out


def _clean_extra(cfg: dict, ch: str, d: dict) -> None:
    """Einen weiteren Kanal aus Formular/API übernehmen. Geheimnisse: leer = unverändert, <feld>_clear löscht."""
    conf = cfg[ch]
    for key, label, secret, _, _ in notify.CHANNEL_FIELDS[ch]:
        value = str(d.get(key) or "").strip()
        if secret:
            if value:
                conf[key] = value
            if d.get(key + "_clear"):
                conf[key] = ""
        else:
            conf[key] = value
        if key in ("webhook_url", "homeserver", "api_url", "server", "url") and conf[key] and \
                not conf[key].startswith(("https://", "http://")):
            raise ValueError(f"{notify.CHANNELS[ch]}: {label} muss mit https:// (oder http:// im eigenen Netz) beginnen")
    if ch == "teams" and conf["webhook_url"] and not conf["webhook_url"].startswith("https://"):
        raise ValueError("Microsoft Teams: Webhook-URL muss mit https:// beginnen")
    if ch == "matrix" and conf["room_id"] and not conf["room_id"].startswith("!"):
        raise ValueError("Matrix: Raum-ID beginnt mit ! (Raumeinstellungen → Erweitert)")
    if ch == "sms":
        if conf["recipients"]:
            conf["recipients"] = ", ".join(notify.sms_recipients(conf["recipients"]))
        conf["method"] = conf["method"].upper()
        if conf["method"] not in ("", "GET", "POST"):
            raise ValueError("SMS-Gateway: Methode GET oder POST")
        if conf["header"] and ":" not in conf["header"]:
            raise ValueError("SMS-Gateway: Anmelde-Header als „Name: Wert“, z. B. Authorization: Bearer {key}")
        if re.search(r"[?&](api_?key|apikey|password|passwd|pass|pw|token|secret)=[^&{]", conf["url"], re.I):
            raise ValueError("SMS-Gateway: Schlüssel/Passwort nicht in die Adresse schreiben – ins Feld „API-Schlüssel "
                             "oder Passwort“ und in der Adresse {key} verwenden (die Adresse ist nicht geheim)")
    if ch == "ntfy" and conf["topic"] and not all(c.isalnum() or c in "-_" for c in conf["topic"]):
        raise ValueError("ntfy: Thema nur aus Buchstaben, Ziffern, - und _")
    conf["enabled"] = bool(d.get("enabled"))
    if conf["enabled"] and notify.missing(cfg, ch):
        raise ValueError(f"{notify.CHANNELS[ch]} lässt sich erst einschalten, wenn eingetragen ist: "
                         + ", ".join(notify.missing(cfg, ch)))
    events = d.get("events")
    conf["events"] = {k: bool((events if isinstance(events, dict) else notify.channel_events(cfg, ch)).get(k))
                      for k in notify.EVENTS}


def save_notify(db: Database, actor: str, data: dict, public_url: str) -> dict:
    """data = {"email": {...}, "slack": {...}, "route_mode": ...} vollständig (Formular bzw. von der API mit den
    bisherigen Werten ergänzt). Geheimnisse: leer = unverändert, email.password_clear löscht das Passwort."""
    from .teams import ROUTE_MODES
    cfg = notify.load_config(db)
    e, s = data.get("email") or {}, data.get("slack") or {}
    email = cfg["email"]
    email["enabled"] = bool(e.get("enabled"))
    email["host"] = str(e.get("host") or "").strip()
    try:
        email["port"] = int(e.get("port") or 587)
    except (TypeError, ValueError):
        raise ValueError("Ungültiger SMTP-Port") from None
    email["security"] = e.get("security") if e.get("security") in ("starttls", "ssl", "none") else "starttls"
    email["username"] = str(e.get("username") or "").strip()
    if e.get("password"):
        email["password"] = str(e.get("password"))
    if e.get("password_clear"):
        email["password"] = ""
    email["sender"] = str(e.get("sender") or "").strip()
    recipients = e.get("recipients") or []
    if isinstance(recipients, str):
        recipients = recipients.replace(",", "\n").splitlines()
    email["recipients"] = [str(r).strip() for r in recipients if str(r).strip()]
    email["to_admins"] = bool(e.get("to_admins"))
    slack = cfg["slack"]
    slack["enabled"] = bool(s.get("enabled"))
    webhook = str(s.get("webhook_url") or "").strip()
    if webhook:
        if not webhook.startswith("https://"):
            raise ValueError("Slack-Webhook muss mit https:// beginnen")
        slack["webhook_url"] = webhook
    email_events, slack_events = e.get("events") or {}, s.get("events") or {}
    email["events"] = {k: bool(email_events.get(k)) for k in notify.EVENTS}
    slack["events"] = {k: bool(slack_events.get(k)) for k in notify.EVENTS}
    for ch in notify.EXTRA_CHANNELS:
        if isinstance(data.get(ch), dict):
            _clean_extra(cfg, ch, data[ch])
    for ch in notify.CHANNELS:                             # Auswahl für Clients: fehlt sie, bleibt die bisherige
        chosen = (data.get(ch) or {}).get("client_events")
        if isinstance(chosen, dict):
            cfg[ch]["client_events"] = {k: bool(chosen.get(k)) for k in notify.CLIENT_EVENTS}
    cfg["events"] = {k: email["events"][k] or slack["events"][k] for k in notify.EVENTS}
    cfg["public_url"] = public_url
    cfg["route_mode"] = data.get("route_mode") if data.get("route_mode") in ROUTE_MODES else "both"
    notify.save_config(db, cfg)
    db.audit(actor, "settings.notify", "aktiv: " + (", ".join(label for ch, label in notify.CHANNELS.items()
                                                              if notify.active(cfg, ch)) or "keine Kanäle"))
    return cfg


# --------------------------------------------------------------------------
# Provisionierung
# --------------------------------------------------------------------------

def set_provisioning(db: Database, default_profile: str, pxe_unknown_action: str) -> None:
    if default_profile and db.get_profile(default_profile):
        db.set_setting("default_profile", default_profile)
    db.set_setting("pxe_unknown_action", "install" if pxe_unknown_action == "install" else "menu")


def set_global_enroll(db: Database, actor: str, enabled: bool) -> None:
    db.set_setting("global_enroll_enabled", "1" if enabled else "0")
    db.audit(actor, "enroll_token.global", "an" if enabled else "aus")


def set_host_approval(db: Database, actor: str, enabled: bool) -> None:
    db.set_setting("host_approval", "1" if enabled else "0")
    db.audit(actor, "host_approval", "an" if enabled else "aus")


def install_command(base: str, token: str, profile: str = "") -> str:
    return f"curl -fsSL '{base}/install.sh?token={token}" + (f"&profile={profile}" if profile else "") + "' | sudo sh"


def pending_action(db: Database, actor: str, pid: str, action: str) -> tuple[str | None, str]:
    """Wartende Registrierung freigeben/ablehnen. Liefert (Host-ID bei Freigabe, Hostname)."""
    p = next((x for x in db.list_pending() if x["id"] == pid), None)
    if not p or action not in ("approve", "reject"):
        raise LookupError("Registrierung nicht gefunden")
    if action == "approve":
        host_id = db.approve_pending(pid)
        db.create_job(host_id, "refresh", {}, created_by=actor)    # Inventar sofort statt erst in 5 min
        db.audit(actor, "host.approve", p["hostname"])
        return host_id, p["hostname"]
    db.reject_pending(pid)
    db.audit(actor, "host.reject", p["hostname"])
    return None, p["hostname"]


# --------------------------------------------------------------------------
# Server-Backup
# --------------------------------------------------------------------------

def save_backup_settings(db: Database, actor: str, enabled: bool, time_: str, keep_days: int, encrypt: str,
                         passphrase: str = "", passphrase2: str = "") -> None:
    h, m = parse_time(time_)                       # ValueError mit Meldung
    if encrypt not in backup.ENCRYPT_MODES:
        raise ValueError("Unbekannte Verschlüsselungs-Einstellung")
    if passphrase:
        if passphrase != passphrase2:
            raise ValueError("Die beiden Passphrasen stimmen nicht überein")
        if len(passphrase) < 12:
            raise ValueError("Passphrase: mindestens 12 Zeichen")
        db.set_setting("backup_passphrase", passphrase)
        db.audit(actor, "backup.passphrase", "neu gesetzt")
    if encrypt != "off" and len(backup.passphrase(db)) < 12:
        raise ValueError("Zum Verschlüsseln zuerst eine Passphrase eintragen (mind. 12 Zeichen)")
    db.set_setting("backup_encrypt", encrypt)
    db.set_setting("backup_enabled", "1" if enabled else "0")
    db.set_setting("backup_time", f"{h:02d}:{m:02d}")
    db.set_setting("backup_keep_days", str(max(1, min(keep_days, 3650))))
    db.audit(actor, "backup.settings", f"{'an' if enabled else 'aus'} {h:02d}:{m:02d}, {keep_days} Tage, "
                                       f"Verschlüsselung {encrypt}")


BACKUP_ERRORS = (OSError, RuntimeError, sqlite3.Error)


def run_backup(db: Database, settings, actor: str) -> dict:
    """Backup sofort; Fehler (BACKUP_ERRORS) werden als letztes Ergebnis vermerkt und weitergereicht."""
    try:
        info = backup.create_backup(db, settings, f"manuell ({actor})", by=actor)
    except BACKUP_ERRORS as e:
        db.set_setting("backup_last_result", f"Fehler: {e}")
        raise
    db.audit(actor, "backup.create", info["name"])
    return info


def offsite_action(db: Database, settings, action: str) -> tuple[bool, str]:
    """Aktion für die Kopie am zweiten Ort: keyscan | test | copy_latest. Liefert (ok, Meldung).
    OffsiteError/OSError werden weitergereicht."""
    cfg = offsite.config(db)
    if action == "keyscan":
        key = offsite.sftp_host_key(cfg["sftp_host"], int(cfg["sftp_port"]))
        cfg["sftp_known_host"] = key
        offsite.save_config(db, {**cfg, **{k: "" for k in offsite.SECRETS}})
        return True, ("Server-Schlüssel übernommen – bitte mit dem Server vergleichen: "
                      + key.split()[-2] + " " + key.split()[-1][:24] + "…")
    if action == "test":
        return True, offsite.test(db)
    if action == "copy_latest":
        latest = backup.list_backups(settings)
        if not latest:
            return False, "Noch kein Backup vorhanden"
        result = offsite.copy_backup(db, settings, latest[0]["name"])
        return (False, result) if result.startswith("Fehler") else (True, result or "Kopie ist ausgeschaltet")
    raise LookupError("Unbekannte Aktion")


# --------------------------------------------------------------------------
# LDAP/SSO
# --------------------------------------------------------------------------

def auth_test(cfg: dict, what: str, username: str, password: str, redirect_uri: str) -> tuple[bool, list[str]]:
    lines: list[str] = []
    ok = True
    start = time.time()
    try:
        if what == "ldap":
            lines = auth_ext.ldap_test(cfg, username.strip(), password)
        elif what == "oidc":
            meta = auth_ext.discover(dict(cfg, oidc_issuer=cfg["oidc_issuer"]))
            lines = [f"Aussteller: {meta['issuer']}", f"Anmeldung: {meta['authorization_endpoint']}",
                     f"Token: {meta['token_endpoint']}", f"Userinfo: {meta.get('userinfo_endpoint') or '–'}",
                     f"Rücksprung-Adresse beim IdP eintragen: {redirect_uri}"]
        else:
            lines = ["Unbekannter Test"]
            ok = False
    except auth_ext.AuthError as e:
        lines.append(f"Fehler: {e}")
        ok = False
    lines.append(f"Dauer: {time.time() - start:.1f} s")
    return ok, lines


# --------------------------------------------------------------------------
# Log-Weiterleitung
# --------------------------------------------------------------------------

def forward_fingerprint(db: Database, actor: str, target: str) -> str:
    """Zertifikats-Fingerprint des Ziels abrufen und übernehmen (ValueError: Ziel unbekannt, OSError: Netz)."""
    cfg = forward.config(db)
    if target == "syslog":
        host, port = cfg["syslog_host"].strip("[]"), int(cfg["syslog_port"])
    elif target in ("splunk", "http"):
        u = urllib.parse.urlsplit(cfg[f"{target}_url"])
        host, port = u.hostname or "", u.port or 443
    else:
        raise ValueError("Unbekanntes Ziel")
    fp = forward.peer_fingerprint(host, port)
    forward.save_config(db, {**{k: v for k, v in cfg.items() if k not in forward.SECRETS},
                             f"{target}_fingerprint": fp})
    db.audit(actor, "forward.fingerprint", f"{target}: {fp}")
    return fp


# --------------------------------------------------------------------------
# Betriebssystem-Ende (EOL)
# --------------------------------------------------------------------------

def eol_rows(db: Database) -> list[dict]:
    """Betriebssysteme der Flotte mit Supportende und Quelle."""
    rows: dict = {}
    for h in db.query("SELECT os_id, os_version, os_pretty FROM hosts WHERE os_id IS NOT NULL AND os_id != ''"):
        k = eol.key_for(h["os_id"], h["os_version"], h["os_pretty"] or "")
        rows.setdefault(k, {"name": h["os_pretty"] or k, "hosts": 0, "os_id": h["os_id"], "ver": h["os_version"],
                            "pretty": h["os_pretty"] or "", "key": k})
        rows[k]["hosts"] += 1
    for r in rows.values():
        found = eol.eol_for(db, r["os_id"], r["ver"], r["pretty"])
        r["eol"], r["source"] = found if found else (None, None)
        if r["eol"]:
            r["left"] = eol.days_left(r["eol"])
            r["eol_de"] = "{2}.{1}.{0}".format(*r["eol"].split("-"))
    return sorted(rows.values(), key=lambda r: r["name"])


def parse_eol_overrides(text: str) -> dict:
    overrides = {}
    for line in str(text or "").splitlines():
        if not line.strip():
            continue
        m = re.match(r"^\s*([a-z0-9._-]+)\s+([0-9a-z.]+)\s*=\s*(\d{4}-\d{2}-\d{2})\s*$", line.strip().lower())
        if not m:
            raise ValueError(f"Zeile nicht verstanden: {line.strip()[:60]} (Format: ubuntu 20.04 = 2030-04-30)")
        overrides[eol.key_for(m.group(1), m.group(2))] = m.group(3)
    return overrides


# --------------------------------------------------------------------------
# Sicherheits-Grundcheck und Sicherheitslücken
# --------------------------------------------------------------------------

def set_baseline_disabled(db: Database, actor: str, enabled: set[str]) -> list[str]:
    """Nur die Prüfungen in `enabled` bleiben an; alle Hosts werden neu bewertet. Liefert die abgeschalteten."""
    off = sorted(c for c in baseline.ALL_CHECKS if c not in enabled)
    db.set_setting("baseline_disabled", json.dumps(off))
    for h in db.query("SELECT id FROM hosts WHERE last_report IS NOT NULL"):
        host = db.get_host(h["id"])
        db.execute("UPDATE hosts SET baseline_score = ? WHERE id = ?", (baseline.evaluate(db, host)["score"], h["id"]))
    db.audit(actor, "baseline.settings", "abgeschaltet: " + (", ".join(off) or "keine"))
    return off


def save_vuln_settings(db: Database, actor: str, enabled: bool, url: str) -> None:
    url = url.strip().rstrip("/")
    if url and not url.startswith(("https://", "http://", "file:///")):
        raise ValueError("Quelle muss mit https://, http:// oder file:/// beginnen")
    db.set_setting("vuln_enabled", "1" if enabled else "0")
    db.set_setting("vuln_url", url)
    db.audit(actor, "vulns.settings", f"{'an' if enabled else 'aus'} {url or 'Standard'}")


def vuln_advisories(db: Database, host: str = "", severity: str = "") -> list[dict]:
    """Sicherheitsmeldungen mit Treffern (optional nur ein Host / ab einer Schwere), schwerste zuerst."""
    where, params = "", []
    if host:
        where = "WHERE h.host_id = ?"
        params.append(host)
    rows = db.query(
        "SELECT a.id, a.summary, a.cves, a.severity, a.url, a.published, COUNT(DISTINCT h.host_id) AS hosts, "
        "GROUP_CONCAT(DISTINCT h.source) AS sources, MIN(h.first_seen) AS first_seen "
        f"FROM vuln_hits h JOIN vuln_advisories a ON a.id = h.advisory_id {where} "
        "GROUP BY a.id", tuple(params))
    if severity:
        rows = [r for r in rows if vulns.severity_rank(r["severity"]) >= vulns.severity_rank(severity)]
    rows.sort(key=lambda r: r["published"], reverse=True)                       # neueste zuerst …
    rows.sort(key=lambda r: (-vulns.severity_rank(r["severity"]), -r["hosts"]))  # … innerhalb von Schwere/Hosts
    # je Meldung: betroffene Hosts und Pakete (für die Karten der Übersicht)
    detail: dict[str, list] = {}
    for h in db.query("SELECT v.advisory_id, v.host_id, v.package, v.installed, v.fixed, hs.hostname FROM vuln_hits v "
                      "JOIN hosts hs ON hs.id = v.host_id " + ("WHERE v.host_id = ? " if host else "") +
                      "ORDER BY hs.hostname, v.package", (host,) if host else ()):
        detail.setdefault(h["advisory_id"], []).append(h)
    for r in rows:
        hits = detail.get(r["id"], [])
        r["host_list"] = list({h["host_id"]: {"id": h["host_id"], "hostname": h["hostname"]} for h in hits}.values())
        r["packages"] = sorted({h["package"] for h in hits})
        versions = {(h["installed"], h["fixed"]) for h in hits}
        r["same_versions"] = versions.pop() if len(versions) == 1 else None
        r["fixed_versions"] = sorted({h["fixed"] for h in hits if h["fixed"]})
        r["cve_list"] = [c.strip() for c in (r.get("cves") or "").split(",") if c.strip()]
    return rows
