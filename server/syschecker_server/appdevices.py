"""Geräte der App (iPhone/iPad, später Android) und ihr Meldungs-Feed.

Jedes Gerät hat zwei Tokens: das Geräte-Token (Rechte wie der Benutzer im Web, im Schlüsselbund hinter Face ID)
und das Feed-Token (darf nur Meldungen lesen – für Hintergrundabruf und Push-Erweiterungen ohne Face ID).
Beide verlängern sich bei Nutzung (90 Tage, siehe db.APP_TOKEN_DAYS) und stehen unter Mein Konto → API-Tokens.

Ereignisse landen – unabhängig von E-Mail, Slack … – in `app_events` (30 Tage). Die App holt sie über den Feed,
Apple Push (apppush.py) und der Stream für die Local-Push-Erweiterung im Firmen-WLAN filtern nach den
Push-Einstellungen des Geräts.
"""

from __future__ import annotations

import hashlib
import json
import ssl

from .db import APP_TOKEN_DAYS, Database, has_role, now

PLATFORMS = ("ios", "ipados", "macos", "android")
SEVERITIES = ("info", "warning", "critical")
_RANK = {"ok": 1, "info": 1, "warning": 2, "critical": 3}
# Kontoereignisse sehen nur Admins (wie Versandprotokoll und Audit-Log im Web)
ADMIN_ONLY_KINDS = frozenset({"account_locked", "admin_added", "user_change"})
KEEP_DAYS = 30


# --------------------------------------------------------------------------
# Ereignisse
# --------------------------------------------------------------------------

def record_event(db: Database, kind: str, severity: str, title: str, body: str, host: dict | None,
                 client: bool = False) -> None:
    db.execute("INSERT INTO app_events(ts, kind, severity, title, body, host_id, hostname, client) "
               "VALUES(?, ?, ?, ?, ?, ?, ?, ?)",
               (now(), kind, severity, title[:300], (body or "")[:2000], (host or {}).get("id"),
                (host or {}).get("hostname"), 1 if client else 0))


def prune(db: Database) -> None:
    db.execute("DELETE FROM app_events WHERE ts < ?", (now() - KEEP_DAYS * 86400,))


def visible(event: dict, role: str) -> bool:
    return event["kind"] not in ADMIN_ONLY_KINDS or has_role(role, "admin")


def wanted(device: dict, event: dict) -> bool:
    """Passt das Ereignis zu den Push-Einstellungen des Geräts (APNs, Stream)?"""
    if not device["push_enabled"]:
        return False
    if event.get("client") and not device.get("push_clients", 1):
        return False
    kinds = json.loads(device.get("events_json") or "[]")
    if kinds and event["kind"] not in kinds:
        return False
    return _RANK.get(event["severity"], 1) >= _RANK.get(device.get("min_severity") or "warning", 2)


def _event_out(e: dict) -> dict:
    return {**{k: e[k] for k in ("id", "ts", "kind", "severity", "title", "body", "host_id", "hostname")},
            "client": bool(e["client"])}


def feed(db: Database, role: str, after: int | None, limit: int = 50) -> dict:
    """Ereignisse für die App. `last_id` ist der Wert für den nächsten Aufruf (`after`) – auch dann richtig, wenn
    dazwischen Ereignisse lagen, die der Benutzer nicht sehen darf."""
    limit = max(1, min(int(limit or 50), 200))
    if after is None:
        rows = db.query("SELECT * FROM app_events ORDER BY id DESC LIMIT ?", (limit * 3,))[::-1]
        events = [_event_out(e) for e in rows if visible(e, role)][-limit:]
        last = rows[-1]["id"] if rows else 0
    else:
        after = max(0, int(after))
        rows = db.query("SELECT * FROM app_events WHERE id > ? ORDER BY id LIMIT ?", (after, limit * 3))
        events, last = [], after
        for e in rows:
            if visible(e, role):
                if len(events) == limit:
                    break
                events.append(_event_out(e))
            last = e["id"]
    return {"now": now(), "last_id": last, "events": events}


def kinds(role: str) -> dict:
    from .notify import EVENTS, SEVERITY
    return {"kinds": [{"kind": k, "label": label, "severity": SEVERITY.get(k, "info"), "default": default,
                       "admin_only": k in ADMIN_ONLY_KINDS}
                      for k, (label, default) in EVENTS.items() if k not in ADMIN_ONLY_KINDS or has_role(role, "admin")],
            "severities": list(SEVERITIES)}


# --------------------------------------------------------------------------
# Geräte
# --------------------------------------------------------------------------

def register(db: Database, row: dict, name: str, platform: str, model: str, app_version: str, ip: str) -> dict:
    """Gerät nach erfolgreicher Anmeldung anlegen: Geräte- und Feed-Token. Die Token-Werte stehen nur hier."""
    name = (name or "").strip()[:80] or "Gerät"
    platform = platform if platform in PLATFORMS else "ios"
    expires = now() + APP_TOKEN_DAYS * 86400
    token = db.create_api_token(row["username"], f"App: {name}", row["role"], expires, kind="device")
    feed_token = db.create_api_token(row["username"], f"App: {name} – Meldungen", "viewer", expires, kind="feed")
    tid = db.one("SELECT id FROM api_tokens WHERE prefix = ? AND username = ? ORDER BY id DESC LIMIT 1",
                 (token[:10], row["username"]))["id"]
    fid = db.one("SELECT id FROM api_tokens WHERE prefix = ? AND username = ? ORDER BY id DESC LIMIT 1",
                 (feed_token[:10], row["username"]))["id"]
    # Voreinstellung wie bei den Benachrichtigungen im Web (z. B. ohne „neuer Cronjob“); in der App änderbar
    from .notify import EVENTS
    events = sorted(k for k, (_, default) in EVENTS.items()
                    if default and (k not in ADMIN_ONLY_KINDS or has_role(row["role"], "admin")))
    cur = db.execute("INSERT INTO devices(username, name, platform, model, app_version, token_id, feed_token_id, "
                     "events_json, created_at, last_seen, last_ip) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                     (row["username"], name, platform, (model or "")[:60], (app_version or "")[:40], tid, fid,
                      json.dumps(events), now(), now(), ip))
    db.audit(row["username"], "device.register", f"{name} ({platform}) von {ip}")
    return {"token": token, "token_id": tid, "feed_token": feed_token, "feed_token_id": fid,
            "device_id": cur.lastrowid, "expires_at": expires, "username": row["username"], "role": row["role"]}


def by_token(db: Database, token_id: int | None) -> dict | None:
    if not token_id:
        return None
    return db.one("SELECT * FROM devices WHERE token_id = ? OR feed_token_id = ?", (token_id, token_id))


def touch(db: Database, device: dict, ip: str) -> None:
    if not device["last_seen"] or now() - device["last_seen"] > 60:
        db.execute("UPDATE devices SET last_seen = ?, last_ip = ? WHERE id = ?", (now(), ip, device["id"]))


def describe(db: Database, device: dict, current_token: int | None = None) -> dict:
    exp = db.one("SELECT expires_at FROM api_tokens WHERE id = ?", (device["token_id"],))
    seen = device.get("stream_seen") or 0
    return {"id": device["id"], "username": device["username"], "name": device["name"],
            "platform": device["platform"], "model": device["model"], "app_version": device["app_version"],
            "created_at": device["created_at"], "last_seen": device["last_seen"], "last_ip": device["last_ip"],
            "expires_at": exp["expires_at"] if exp else None,
            "current": bool(current_token) and current_token in (device["token_id"], device["feed_token_id"]),
            "push": {"enabled": bool(device["push_enabled"]), "events": json.loads(device["events_json"] or "[]"),
                     "min_severity": device["min_severity"], "clients": bool(device["push_clients"]), "apns": bool(device["apns_token"]),
                     "apns_env": device["apns_env"], "last_push_at": device["last_push_at"],
                     "last_push_error": device["last_push_error"],
                     "local_push_connected": bool(seen) and now() - seen < 90, "local_push_seen": seen or None}}


def list_devices(db: Database, username: str | None = None) -> list[dict]:
    if username:
        return db.query("SELECT * FROM devices WHERE username = ? ORDER BY last_seen DESC", (username,))
    return db.query("SELECT * FROM devices ORDER BY username, last_seen DESC")


def update(db: Database, device: dict, body: dict) -> dict:
    """Einstellungen des eigenen Geräts (nur mit dem Geräte-Token)."""
    from .notify import EVENTS
    sets: dict = {}
    if "name" in body:
        name = str(body["name"] or "").strip()[:80]
        if not name:
            raise ValueError("Gerätename fehlt")
        sets["name"] = name
    if "app_version" in body:
        sets["app_version"] = str(body["app_version"] or "")[:40]
    if "push_enabled" in body:
        sets["push_enabled"] = 1 if body["push_enabled"] else 0
    if "push_clients" in body:
        sets["push_clients"] = 1 if body["push_clients"] else 0
    if "events" in body:
        events = body["events"] or []
        if not isinstance(events, list) or any(e not in EVENTS for e in events):
            raise ValueError("Unbekannte Ereignisart")
        sets["events_json"] = json.dumps(sorted(set(events)))
    if "min_severity" in body:
        if body["min_severity"] not in SEVERITIES:
            raise ValueError("min_severity: info, warning oder critical")
        sets["min_severity"] = body["min_severity"]
    if "apns_token" in body:
        tok = str(body["apns_token"] or "").strip().lower()
        if tok and (len(tok) < 32 or len(tok) > 200 or any(c not in "0123456789abcdef" for c in tok)):
            raise ValueError("APNs-Gerätetoken ungültig (Hex erwartet)")
        sets["apns_token"] = tok
        sets["last_push_error"] = ""
    if "apns_env" in body:
        if body["apns_env"] not in ("sandbox", "production"):
            raise ValueError("apns_env: sandbox oder production")
        sets["apns_env"] = body["apns_env"]
    if sets:
        db.execute(f"UPDATE devices SET {', '.join(f'{k} = ?' for k in sets)} WHERE id = ?",
                   (*sets.values(), device["id"]))
    return db.one("SELECT * FROM devices WHERE id = ?", (device["id"],))


def revoke(db: Database, device_id: int, actor: str, username: str | None = None) -> bool:
    """Gerät abmelden: beide Tokens widerrufen (das Gerät verschwindet mit dem Geräte-Token)."""
    dev = db.one("SELECT * FROM devices WHERE id = ?" + (" AND username = ?" if username else ""),
                 (device_id, username) if username else (device_id,))
    if not dev:
        return False
    for tid in (dev["feed_token_id"], dev["token_id"]):
        if tid:
            db.execute("DELETE FROM api_tokens WHERE id = ?", (tid,))
    db.execute("DELETE FROM devices WHERE id = ?", (device_id,))
    db.audit(actor, "device.revoke", f"{dev['name']} ({dev['username']})")
    return True


# --------------------------------------------------------------------------
# Koppeln (QR-Code in der Weboberfläche)
# --------------------------------------------------------------------------

def ca_fingerprint(settings) -> str | None:
    pem = settings.ca_pem()
    if not pem:
        return None
    try:
        return hashlib.sha256(ssl.PEM_cert_to_DER_cert(pem)).hexdigest()
    except ValueError:
        return None


def pairing(settings, base_url: str) -> dict:
    url = (settings.public_url or base_url).rstrip("/")
    data = {"url": url, "ca_sha256": ca_fingerprint(settings), "name": "syschecker"}
    return {**data, "payload": json.dumps(data, separators=(",", ":"))}
