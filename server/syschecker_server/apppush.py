"""Apple Push (APNs) für die App – inhaltsleer.

An Apple geht nur „syschecker: N neue Meldungen“ als Lokalisierungsschlüssel (PUSH_TITLE, PUSH_BODY_1/PUSH_BODY_N)
und die Nummer des letzten bekannten Ereignisses (`sc.after`). Hostnamen, Titel oder Texte verlassen das Netz nicht:
Die Notification Service Extension der App holt die Details per VPN/LAN aus dem Feed (Feed-Token) und ersetzt den
Text – ist der Server nicht erreichbar, bleibt der neutrale Text.

Braucht eine ausgehende Verbindung zu api.push.apple.com:443 (HTTP/2) – keine eingehende. Schlüssel: ein APNs-Key
(.p8) aus dem Apple-Developer-Konto mit Team-ID und Key-ID; Topic ist die Bundle-ID der App.
"""

from __future__ import annotations

import base64
import json
import logging
import threading
import time

from . import appdevices
from .db import Database, now

log = logging.getLogger("syschecker.apppush")

HOSTS = {"production": "https://api.push.apple.com", "sandbox": "https://api.sandbox.push.apple.com"}
DEFAULT = {"enabled": False, "team_id": "", "key_id": "", "bundle_id": "", "private_key": ""}
GONE = ("BadDeviceToken", "Unregistered", "DeviceTokenNotForTopic")
_jwt: dict = {}
_lock = threading.Lock()


def load(db: Database) -> dict:
    cfg = dict(DEFAULT)
    cfg.update(json.loads(db.get_setting("app_push") or "{}"))
    return cfg


def masked(cfg: dict) -> dict:
    return {"enabled": bool(cfg["enabled"]), "team_id": cfg["team_id"], "key_id": cfg["key_id"],
            "bundle_id": cfg["bundle_id"], "key_set": bool(cfg["private_key"])}


def missing(cfg: dict) -> list[str]:
    return [label for key, label in (("team_id", "Team-ID"), ("key_id", "Key-ID"), ("bundle_id", "Bundle-ID"),
                                     ("private_key", "Schlüssel (.p8)")) if not cfg.get(key)]


def active(cfg: dict) -> bool:
    return bool(cfg["enabled"]) and not missing(cfg)


def save(db: Database, actor: str, body: dict) -> dict:
    cfg = load(db)
    for key in ("team_id", "key_id", "bundle_id"):
        if key in body:
            cfg[key] = str(body[key] or "").strip()
    for key, size in (("team_id", 10), ("key_id", 10)):
        if cfg[key] and (len(cfg[key]) != size or not cfg[key].isalnum()):
            raise ValueError(f"{'Team-ID' if key == 'team_id' else 'Key-ID'}: 10 Zeichen (Buchstaben/Ziffern)")
    if cfg["bundle_id"] and (" " in cfg["bundle_id"] or "." not in cfg["bundle_id"]):
        raise ValueError("Bundle-ID ungültig (z. B. de.firma.syschecker)")
    key = str(body.get("private_key") or "").strip()
    if key:                                     # leer = bisherigen Schlüssel behalten
        _private_key(key)                       # prüft das Format
        cfg["private_key"] = key
    if "enabled" in body:
        cfg["enabled"] = bool(body["enabled"])
    if cfg["enabled"] and missing(cfg):
        raise ValueError("Zum Einschalten fehlt: " + ", ".join(missing(cfg)))
    db.set_setting("app_push", json.dumps(cfg))
    _jwt.clear()
    db.audit(actor, "settings.app_push", "an" if cfg["enabled"] else "aus")
    return masked(cfg)


# --------------------------------------------------------------------------
# Token (JWT, ES256) und Versand
# --------------------------------------------------------------------------

def _private_key(pem: str):
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives.serialization import load_pem_private_key
    try:
        key = load_pem_private_key(pem.encode(), password=None)
    except (ValueError, TypeError) as e:
        raise ValueError("Schlüssel ist keine gültige .p8-Datei (PEM, „-----BEGIN PRIVATE KEY-----“)") from e
    if not isinstance(key, ec.EllipticCurvePrivateKey):
        raise ValueError("Schlüssel ist kein APNs-Schlüssel (EC P-256 erwartet)")
    return key


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def provider_token(cfg: dict) -> str:
    """JWT für APNs; Apple verlangt eine Erneuerung frühestens alle 20 und spätestens alle 60 Minuten."""
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
    cache_key = (cfg["team_id"], cfg["key_id"], cfg["private_key"])
    with _lock:
        if _jwt.get("key") == cache_key and time.time() - _jwt["at"] < 45 * 60:
            return _jwt["token"]
        header = _b64(json.dumps({"alg": "ES256", "kid": cfg["key_id"]}).encode())
        claims = _b64(json.dumps({"iss": cfg["team_id"], "iat": int(time.time())}).encode())
        der = _private_key(cfg["private_key"]).sign(f"{header}.{claims}".encode(), ec.ECDSA(hashes.SHA256()))
        r, s = decode_dss_signature(der)
        token = f"{header}.{claims}.{_b64(r.to_bytes(32, 'big') + s.to_bytes(32, 'big'))}"
        _jwt.update(key=cache_key, at=time.time(), token=token)
        return token


def _send_http2(url: str, headers: dict, payload: bytes) -> tuple[int, str]:
    import httpx
    from . import tlsctx
    with httpx.Client(http2=True, timeout=15, verify=tlsctx.context()) as client:
        resp = client.post(url, headers=headers, content=payload)
    reason = ""
    if resp.status_code != 200:
        try:
            reason = resp.json().get("reason", "")
        except ValueError:
            reason = resp.text[:200]
    return resp.status_code, reason


transport = _send_http2                 # austauschbar für Tests


def payload(count: int, after: int, critical: bool) -> dict:
    return {"aps": {"alert": {"title-loc-key": "PUSH_TITLE",
                              "loc-key": "PUSH_BODY_1" if count == 1 else "PUSH_BODY_N",
                              "loc-args": [] if count == 1 else [str(count)]},
                    "sound": "default", "mutable-content": 1, "thread-id": "syschecker",
                    "interruption-level": "time-sensitive" if critical else "active"},
            "sc": {"after": after}}


def send(db: Database, cfg: dict, device: dict, body: dict) -> str:
    """Schickt an ein Gerät; liefert "" oder den Fehler. Ungültige Gerätetokens werden gelöscht."""
    url = f"{HOSTS.get(device['apns_env'], HOSTS['production'])}/3/device/{device['apns_token']}"
    headers = {"authorization": f"bearer {provider_token(cfg)}", "apns-topic": cfg["bundle_id"],
               "apns-push-type": "alert", "apns-priority": "10"}
    try:
        status, reason = transport(url, headers, json.dumps(body, separators=(",", ":")).encode())
    except Exception as e:  # noqa: BLE001 - Netzwerkfehler protokollieren, nicht abbrechen
        status, reason = 0, f"nicht erreichbar: {e}"
    error = "" if status == 200 else f"{status} {reason}".strip()
    if reason in GONE:
        db.execute("UPDATE devices SET apns_token = '', last_push_error = ? WHERE id = ?",
                   (f"Gerätetoken ungültig ({reason}) – App neu öffnen", device["id"]))
    else:
        db.execute("UPDATE devices SET last_push_at = ?, last_push_error = ? WHERE id = ?",
                   (now() if status == 200 else device["last_push_at"], error[:300], device["id"]))
    return error


def deliver(db: Database) -> int:
    """Neue Ereignisse seit dem letzten Durchlauf: je Gerät höchstens ein (gebündelter) Push. Läuft im worker."""
    last = db.get_setting("apns_last_event")
    newest = db.one("SELECT MAX(id) AS m FROM app_events")["m"] or 0
    if last is None or not active(cfg := load(db)):
        db.set_setting("apns_last_event", str(newest))       # beim Einschalten keine alten Meldungen nachschicken
        return 0
    events = db.query("SELECT * FROM app_events WHERE id > ? ORDER BY id LIMIT 500", (int(last),))
    if not events:
        return 0
    db.set_setting("apns_last_event", str(events[-1]["id"]))
    devices = db.query("SELECT d.*, u.role FROM devices d JOIN users u ON u.username = d.username "
                       "WHERE d.apns_token != '' AND d.push_enabled = 1 AND u.disabled = 0")
    sent = 0
    for dev in devices:
        mine = [e for e in events if appdevices.visible(e, dev["role"]) and appdevices.wanted(dev, e)]
        if not mine:
            continue
        error = send(db, cfg, dev, payload(len(mine), mine[0]["id"] - 1,
                                           any(e["severity"] == "critical" for e in mine)))
        if error:
            log.warning("APNs an Gerät %s (%s): %s", dev["name"], dev["username"], error)
        else:
            sent += 1
    return sent


def send_test(db: Database, username: str) -> dict:
    cfg = load(db)
    if missing(cfg):
        raise ValueError("Apple Push ist nicht eingerichtet (fehlt: " + ", ".join(missing(cfg)) + ")")
    devices = db.query("SELECT * FROM devices WHERE username = ? AND apns_token != ''", (username,))
    if not devices:
        raise ValueError("Keines deiner Geräte hat Push-Mitteilungen aktiviert (App öffnen und Mitteilungen erlauben)")
    newest = db.one("SELECT MAX(id) AS m FROM app_events")["m"] or 0
    errors = [f"{d['name']}: {e}" for d in devices if (e := send(db, cfg, d, payload(1, newest, False)))]
    return {"sent": len(devices) - len(errors), "errors": errors}
