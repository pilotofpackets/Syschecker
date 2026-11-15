"""Weiterleitung von Audit-Log und Ereignissen an Syslog, Splunk (HTTP Event Collector) und SIEM-Systeme.

Jeder Audit-Eintrag (Anmeldungen, Fehlversuche, Jobs, Änderungen …) und jedes Ereignis (Sicherheitsupdates,
offline, Zustand, Dateiänderungen, Grundschutz …) landet in einer **dauerhaften Warteschlange** (``log_outbox``).
Ein Hintergrund-Thread schickt sie alle paar Sekunden gebündelt an jedes eingeschaltete Ziel und merkt sich je Ziel,
bis wohin es angekommen ist – fällt ein Ziel aus, holt es nach (bis zu 7 Tage bzw. 100 000 Einträge).

Ereignisse werden **immer** weitergeleitet – auch wenn sie für E-Mail/Slack abgeschaltet sind oder der Host im
Wartungsmodus ist (Nachvollziehbarkeit).

Ziele:
- **Syslog** (RFC 5424) über UDP, TCP oder TLS; Nachricht als JSON oder CEF (ArcSight/QRadar/Sentinel/…)
- **Splunk HEC** (``/services/collector/event``), Token, Index, Sourcetype
- **HTTP/JSON** (z. B. Elastic, Graylog, Logstash, eigene Annahme): JSON-Array per POST, optional eigener Header
TLS: System-CAs + interne CA (+ optional eigene CA) **oder** Zertifikat per SHA-256-Fingerprint gepinnt.
"""

from __future__ import annotations

import hashlib
import http.client
import json
import logging
import re
import socket
import ssl
import threading
import time
import urllib.parse
from datetime import datetime, timezone

from . import __version__, i18n, tlsctx
from . import standby
from .db import Database, now

log = logging.getLogger("syschecker.forward")

TARGETS = ("syslog", "splunk", "http")
DEFAULTS = {
    "syslog_enabled": False, "syslog_host": "", "syslog_port": 514, "syslog_protocol": "udp",
    "syslog_format": "json", "syslog_facility": 13, "syslog_framing": "lf", "syslog_ca": "", "syslog_fingerprint": "",
    "splunk_enabled": False, "splunk_url": "", "splunk_token": "", "splunk_index": "", "splunk_sourcetype": "syschecker",
    "splunk_source": "syschecker", "splunk_ca": "", "splunk_fingerprint": "",
    "http_enabled": False, "http_url": "", "http_header_name": "", "http_header_value": "", "http_ca": "",
    "http_fingerprint": "",
}
SECRETS = ("splunk_token", "http_header_value")
FACILITIES = {16: "local0", 17: "local1", 18: "local2", 19: "local3", 20: "local4", 21: "local5", 22: "local6",
              23: "local7", 13: "log audit", 10: "authpriv", 1: "user"}
SYSLOG_SEV = {"critical": 2, "warning": 4, "info": 6, "ok": 6, "notice": 5}
CEF_SEV = {"critical": 9, "warning": 6, "notice": 4, "info": 3, "ok": 2}
BATCH = 500
MAX_ROWS = 100_000
MAX_AGE = 7 * 86400
FP_RE = re.compile(r"^([0-9A-Fa-f]{2}:?){32}$")

_cache: dict = {"at": 0.0, "cfg": None}


# --------------------------------------------------------------------------
# Einstellungen
# --------------------------------------------------------------------------

def config(db: Database, cached: bool = False) -> dict:
    if cached and _cache["cfg"] is not None and time.time() - _cache["at"] < 10:
        return _cache["cfg"]
    cfg = dict(DEFAULTS)
    try:
        cfg.update(json.loads(db.get_setting("forward") or "{}"))
    except ValueError:
        pass
    _cache.update(at=time.time(), cfg=cfg)
    return cfg


def enabled_targets(cfg: dict) -> list[str]:
    return [t for t in TARGETS if cfg.get(f"{t}_enabled")]


def save_config(db: Database, form: dict) -> dict:
    cfg = config(db)
    for key, default in DEFAULTS.items():
        if key in SECRETS:
            if str(form.get(key) or "").strip():
                cfg[key] = str(form[key]).strip()
            elif form.get(f"{key}_clear"):
                cfg[key] = ""
            continue
        if isinstance(default, bool):
            cfg[key] = bool(form.get(key))
        elif isinstance(default, int):
            try:
                cfg[key] = int(str(form.get(key) or default))
            except ValueError:
                raise ValueError(f"{key}: Zahl erwartet") from None
        elif key in form:
            cfg[key] = str(form.get(key) or "").strip()
    if cfg["syslog_protocol"] not in ("udp", "tcp", "tls"):
        raise ValueError("Syslog: Protokoll udp, tcp oder tls")
    if cfg["syslog_format"] not in ("json", "cef"):
        raise ValueError("Syslog: Format json oder cef")
    if cfg["syslog_framing"] not in ("lf", "octet"):
        raise ValueError("Syslog: Trennung lf oder octet")
    if cfg["syslog_facility"] not in FACILITIES:
        raise ValueError("Syslog: unbekannte Facility")
    if not 1 <= cfg["syslog_port"] <= 65535:
        raise ValueError("Syslog: Port 1–65535")
    if cfg["syslog_host"] and not re.match(r"^[A-Za-z0-9.\-:\[\]]+$", cfg["syslog_host"]):
        raise ValueError("Syslog: ungültiger Servername")
    if cfg["syslog_enabled"] and not cfg["syslog_host"]:
        raise ValueError("Syslog: Server angeben")
    for t in ("splunk", "http"):
        url = cfg[f"{t}_url"]
        if url and not url.startswith("https://") and not url.startswith("http://127.0.0.1"):
            raise ValueError(f"{'Splunk' if t == 'splunk' else 'HTTP'}: Adresse muss mit https:// beginnen")
        if cfg[f"{t}_enabled"] and not url:
            raise ValueError(f"{'Splunk' if t == 'splunk' else 'HTTP'}: Adresse angeben")
    if cfg["splunk_enabled"] and not cfg["splunk_token"]:
        raise ValueError("Splunk: HEC-Token angeben")
    if cfg["http_header_name"] and not re.match(r"^[A-Za-z0-9-]{1,64}$", cfg["http_header_name"]):
        raise ValueError("HTTP: ungültiger Header-Name")
    for t in TARGETS:
        fp = cfg[f"{t}_fingerprint"]
        if fp and not FP_RE.match(fp.replace(" ", "")):
            raise ValueError("Fingerprint: SHA-256, 64 Hex-Zeichen (mit oder ohne Doppelpunkte)")
        if cfg[f"{t}_ca"] and "BEGIN CERTIFICATE" not in cfg[f"{t}_ca"]:
            raise ValueError("CA-Zertifikat im PEM-Format einfügen")
    db.set_setting("forward", json.dumps(cfg))
    _cache.update(at=0.0, cfg=None)
    # neu eingeschaltete Ziele beginnen ab jetzt (kein Nachschieben der ganzen Warteschlange)
    top = db.one("SELECT MAX(id) AS id FROM log_outbox")["id"] or 0
    for t in TARGETS:
        if cfg[f"{t}_enabled"] and db.get_setting(f"forward_pos:{t}") is None:
            db.set_setting(f"forward_pos:{t}", str(top))
        if not cfg[f"{t}_enabled"]:
            db.execute("DELETE FROM settings WHERE key = ?", (f"forward_pos:{t}",))
    return cfg


def masked(cfg: dict) -> dict:
    return {k: (bool(v) if k in SECRETS else v) for k, v in cfg.items()}


# --------------------------------------------------------------------------
# Erfassen
# --------------------------------------------------------------------------

def _audit_severity(action: str) -> str:
    if any(x in action for x in ("failed", "lock", "denied", "mfa_failed")):
        return "warning"
    if any(x in action for x in ("delete", "rollback", "reset", "admin", "token")):
        return "notice"
    return "info"


def enqueue(db: Database, record: dict) -> None:
    """Einen Eintrag vormerken (nur wenn mindestens ein Ziel eingeschaltet ist)."""
    if not enabled_targets(config(db, cached=True)):
        return
    db.execute("INSERT INTO log_outbox(ts, payload) VALUES(?, ?)", (record.get("ts") or now(), json.dumps(record)))


def audit_hook(db: Database):
    def hook(username, action, detail):
        enqueue(db, {"ts": now(), "type": "audit", "action": action, "severity": _audit_severity(action),
                     "user": username or "", "message": f"{username or 'system'}: {action}",
                     "detail": i18n.t(detail, i18n.default_language(db)) if isinstance(detail, str) else detail})
    return hook


def event(db: Database, kind: str, severity: str, title: str, body: str, host: dict | None) -> None:
    lang = i18n.default_language(db)
    enqueue(db, {"ts": now(), "type": "event", "action": kind, "severity": severity, "user": "",
                 "host": (host or {}).get("hostname") or "", "host_id": (host or {}).get("id") or "",
                 "message": i18n.t(title, lang), "detail": i18n.t(body, lang)})      # Standardsprache


# --------------------------------------------------------------------------
# Formate
# --------------------------------------------------------------------------

def _iso(ts: float) -> str:
    return datetime.fromtimestamp(ts, timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def as_json(rec: dict, server: str) -> dict:
    return {"time": _iso(rec["ts"]), "app": "syschecker", "server": server, "type": rec["type"],
            "action": rec["action"], "severity": rec["severity"], "user": rec.get("user") or None,
            "host": rec.get("host") or None, "host_id": rec.get("host_id") or None, "message": rec["message"],
            "detail": rec.get("detail") or None}


def _cef_head(v: str) -> str:
    return str(v).replace("\\", "\\\\").replace("|", "\\|").replace("\n", " ").replace("\r", " ")


def _cef_ext(v: str) -> str:
    return str(v).replace("\\", "\\\\").replace("=", "\\=").replace("\r", "").replace("\n", "\\n")


def as_cef(rec: dict) -> str:
    ext = [f"rt={int(rec['ts'] * 1000)}", f"cat={_cef_ext(rec['type'])}"]
    if rec.get("user"):
        ext.append(f"suser={_cef_ext(rec['user'])}")
    if rec.get("host"):
        ext.append(f"dhost={_cef_ext(rec['host'])}")
    ext.append(f"msg={_cef_ext(rec['message'])}")
    if rec.get("detail"):
        ext += ["cs1Label=detail", f"cs1={_cef_ext(rec['detail'][:2000])}"]
    return (f"CEF:0|syschecker|syschecker|{_cef_head(__version__)}|{_cef_head(rec['action'])}|"
            f"{_cef_head(rec['message'][:200])}|{CEF_SEV.get(rec['severity'], 3)}|" + " ".join(ext))


def syslog_line(rec: dict, cfg: dict, server: str) -> str:
    pri = int(cfg["syslog_facility"]) * 8 + SYSLOG_SEV.get(rec["severity"], 6)
    msgid = re.sub(r"[^\x21-\x7e]", "_", rec["action"])[:32] or "-"
    body = as_cef(rec) if cfg["syslog_format"] == "cef" else json.dumps(as_json(rec, server), ensure_ascii=False)
    host = re.sub(r"[^\x21-\x7e]", "_", server)[:255] or "-"
    return f"<{pri}>1 {_iso(rec['ts'])} {host} syschecker - {msgid} - {body}"


# --------------------------------------------------------------------------
# Transporte
# --------------------------------------------------------------------------

class ForwardError(Exception):
    pass


def _tls_context(cfg: dict, prefix: str) -> tuple[ssl.SSLContext, str]:
    fp = (cfg.get(f"{prefix}_fingerprint") or "").replace(":", "").replace(" ", "").upper()
    if fp:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE          # Fingerprint wird nach dem Handshake geprüft
        return ctx, fp
    return tlsctx.context(cfg.get(f"{prefix}_ca") or ""), ""


def _check_fp(sock: ssl.SSLSocket, want: str) -> None:
    if want and hashlib.sha256(sock.getpeercert(binary_form=True)).hexdigest().upper() != want:
        raise ForwardError("Zertifikats-Fingerprint stimmt nicht überein")


def peer_fingerprint(host: str, port: int) -> str:
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    with socket.create_connection((host, port), timeout=10) as raw, ctx.wrap_socket(raw, server_hostname=host) as s:
        d = hashlib.sha256(s.getpeercert(binary_form=True)).hexdigest().upper()
    return ":".join(d[i:i + 2] for i in range(0, 64, 2))


def send_syslog(cfg: dict, lines: list[str]) -> None:
    host, port, proto = cfg["syslog_host"], int(cfg["syslog_port"]), cfg["syslog_protocol"]
    try:
        if proto == "udp":
            with socket.socket(socket.AF_INET6 if ":" in host.strip("[]") else socket.AF_INET,
                               socket.SOCK_DGRAM) as s:
                for line in lines:
                    s.sendto(line.encode("utf-8")[:8000], (host.strip("[]"), port))
            return
        payload = b""
        for line in lines:
            data = line.encode("utf-8")
            payload += (f"{len(data)} ".encode() + data) if cfg["syslog_framing"] == "octet" else data + b"\n"
        with socket.create_connection((host.strip("[]"), port), timeout=10) as raw:
            if proto == "tls":
                ctx, fp = _tls_context(cfg, "syslog")
                with ctx.wrap_socket(raw, server_hostname=host.strip("[]")) as s:
                    _check_fp(s, fp)
                    s.sendall(payload)
            else:
                raw.sendall(payload)
    except (OSError, ssl.SSLError) as e:
        raise ForwardError(f"Syslog {host}:{port}/{proto}: {e}") from None


def _post(url: str, body: bytes, headers: dict, cfg: dict, prefix: str) -> tuple[int, bytes]:
    u = urllib.parse.urlsplit(url)
    path = (u.path or "/") + (f"?{u.query}" if u.query else "")
    try:
        if u.scheme == "https":
            ctx, fp = _tls_context(cfg, prefix)
            conn = http.client.HTTPSConnection(u.hostname, u.port or 443, timeout=15, context=ctx)
            conn.connect()
            _check_fp(conn.sock, fp)
        else:
            conn = http.client.HTTPConnection(u.hostname, u.port or 80, timeout=15)
        try:
            conn.request("POST", path, body=body, headers=headers)
            resp = conn.getresponse()
            return resp.status, resp.read()[:2000]
        finally:
            conn.close()
    except (OSError, ssl.SSLError, http.client.HTTPException) as e:
        raise ForwardError(f"{u.hostname}: {e}") from None


def send_splunk(cfg: dict, records: list[dict], server: str) -> None:
    url = cfg["splunk_url"].rstrip("/")
    if not url.endswith("/services/collector/event"):
        url += "/services/collector/event"
    events = []
    for r in records:
        ev = {"time": r["ts"], "host": r.get("host") or server, "source": cfg["splunk_source"] or "syschecker",
              "sourcetype": cfg["splunk_sourcetype"] or "syschecker", "event": as_json(r, server)}
        if cfg["splunk_index"]:
            ev["index"] = cfg["splunk_index"]
        events.append(json.dumps(ev, ensure_ascii=False))
    status, raw = _post(url, "\n".join(events).encode("utf-8"),
                        {"Authorization": f"Splunk {cfg['splunk_token']}", "Content-Type": "application/json"},
                        cfg, "splunk")
    if status >= 300:
        raise ForwardError(f"Splunk antwortet mit HTTP {status}: {raw.decode('utf-8', 'replace')[:300]}")


def send_http(cfg: dict, records: list[dict], server: str) -> None:
    headers = {"Content-Type": "application/json"}
    if cfg["http_header_name"]:
        headers[cfg["http_header_name"]] = cfg["http_header_value"]
    status, raw = _post(cfg["http_url"], json.dumps([as_json(r, server) for r in records],
                                                    ensure_ascii=False).encode("utf-8"), headers, cfg, "http")
    if status >= 300:
        raise ForwardError(f"HTTP {status}: {raw.decode('utf-8', 'replace')[:300]}")


def send(target: str, cfg: dict, records: list[dict], server: str) -> None:
    if target == "syslog":
        send_syslog(cfg, [syslog_line(r, cfg, server) for r in records])
    elif target == "splunk":
        send_splunk(cfg, records, server)
    else:
        send_http(cfg, records, server)


# --------------------------------------------------------------------------
# Versand
# --------------------------------------------------------------------------

def server_name() -> str:
    return socket.gethostname()


def _status(db: Database) -> dict:
    try:
        return json.loads(db.get_setting("forward_status") or "{}")
    except ValueError:
        return {}


def run_once(db: Database, server: str | None = None) -> dict:
    """Ausstehende Einträge an alle eingeschalteten Ziele; liefert {Ziel: Anzahl gesendet}."""
    cfg = config(db)
    server = server or server_name()
    targets = enabled_targets(cfg)
    status = _status(db)
    sent = {}
    if not targets:
        db.execute("DELETE FROM log_outbox")
        return sent
    for t in targets:
        pos = int(db.get_setting(f"forward_pos:{t}") or 0)
        rows = db.query("SELECT id, payload FROM log_outbox WHERE id > ? ORDER BY id LIMIT ?", (pos, BATCH))
        if not rows:
            continue
        try:
            send(t, cfg, [json.loads(r["payload"]) for r in rows], server)
        except ForwardError as e:
            status[t] = {**status.get(t, {}), "error": str(e)[:500], "error_at": now()}
            log.warning("Weiterleitung %s: %s", t, e)
            continue
        db.set_setting(f"forward_pos:{t}", str(rows[-1]["id"]))
        status[t] = {**status.get(t, {}), "ok_at": now(), "error": "", "sent": status.get(t, {}).get("sent", 0)
                     + len(rows)}
        sent[t] = len(rows)
    db.set_setting("forward_status", json.dumps(status))
    # angekommen bei allen Zielen -> löschen; Obergrenze gegen Volllaufen bei dauerhaft ausgefallenem Ziel
    low = min(int(db.get_setting(f"forward_pos:{t}") or 0) for t in targets)
    db.execute("DELETE FROM log_outbox WHERE id <= ?", (low,))
    db.execute("DELETE FROM log_outbox WHERE ts < ?", (now() - MAX_AGE,))
    over = db.one("SELECT COUNT(*) AS n FROM log_outbox")["n"] - MAX_ROWS
    if over > 0:
        db.execute("DELETE FROM log_outbox WHERE id IN (SELECT id FROM log_outbox ORDER BY id LIMIT ?)", (over,))
        log.warning("Weiterleitung: %d alte Einträge verworfen (Ziel zu lange nicht erreichbar)", over)
    return sent


def test(db: Database, target: str) -> str:
    cfg = config(db)
    rec = {"ts": time.time(), "type": "audit", "action": "forward.test", "severity": "info", "user": "syschecker",
           "message": i18n.t("Testnachricht von syschecker", i18n.default_language(db)),
           "detail": i18n.t("Wenn das ankommt, funktioniert die Weiterleitung.", i18n.default_language(db))}
    send(target, cfg, [rec], server_name())
    return "Testnachricht verschickt"


def pending(db: Database) -> dict:
    cfg = config(db)
    return {t: db.one("SELECT COUNT(*) AS n FROM log_outbox WHERE id > ?",
                      (int(db.get_setting(f"forward_pos:{t}") or 0),))["n"] for t in enabled_targets(cfg)}


class Forwarder:
    """Hintergrund-Thread: alle paar Sekunden ausstehende Einträge verschicken."""

    def __init__(self, db: Database, interval: int = 5):
        self.db, self.interval = db, interval
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None

    def start(self) -> None:
        if self._thread:
            return

        def loop():
            while not self._stop.wait(self.interval):
                try:
                    if standby.active():
                        run_once(self.db)
                except Exception:  # noqa: BLE001 – Thread darf nicht sterben
                    log.exception("Weiterleitung")
        self._thread = threading.Thread(target=loop, name="syschecker-forward", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        if self._thread:
            self._thread.join(timeout=5)
            self._thread = None
