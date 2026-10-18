"""Geräte finden: Active Directory (nur lesend) und DHCP-Leases (Kea, Windows-DHCP über den Agent, OPNsense).

Alles landet in „Gefundene Geräte“ (Tabelle discovered_devices). Ein Gerät wird über die MAC-Adresse (DHCP) bzw.
den Rechnernamen (AD) zusammengeführt und mit einem vorhandenen Host verknüpft, wenn MAC oder Name passen.
Gefundene Geräte werden nur aufgelistet – nie angefasst. Erst wenn du ein Gerät aufnimmst (Agent per GPO oder
SSH-Push), bekommt es einen Agent; als „fremd“ markierte Geräte bleiben dauerhaft außen vor.

Quellen:
- **AD**: Computerkonten (Name, DNS-Name, Betriebssystem, OU, letzte Anmeldung, aktiviert?) per LDAP mit einem
  Lesekonto – oder mit der Verbindung der Web-Anmeldung (Verwaltung → Anmeldung).
- **Kea**: Control Agent (``lease4-get-all``, Hook ``libdhcp_lease_cmds``), optional mit Basic-Auth.
- **Windows-DHCP**: der syschecker-Agent auf dem DHCP-Server liefert die Leases mit (``Get-DhcpServerv4Lease``) –
  keine Zugangsdaten nötig, nur den Host als DHCP-Server auswählen.
- **OPNsense**: API-Schlüssel (System → Zugang → Benutzer → API-Schlüssel), Leases aus Kea, Dnsmasq oder ISC-DHCP.
"""

from __future__ import annotations

import base64
import hashlib
import http.client
import json
import logging
import re
import ssl
import threading
import time
import urllib.parse
from datetime import datetime, timezone

from . import clients, tlsctx
from .db import Database, now

log = logging.getLogger("syschecker.discovery")
STATUSES = {"new": "neu", "ignored": "ignoriert", "foreign": "fremd"}
DEFAULTS = {
    "interval_minutes": 30, "notify_new": True, "only_client_networks": True,
    "ad": {"enabled": False, "use_login_ldap": False, "urls": "", "starttls": False, "bind_dn": "",
           "bind_password": "", "base_dn": "", "filter": "(objectCategory=computer)"},
    "kea": {"enabled": False, "url": "", "username": "", "password": "", "fingerprint": ""},
    "opnsense": {"enabled": False, "url": "", "api_key": "", "api_secret": "", "fingerprint": ""},
    "windows_dhcp": {"enabled": False, "host_ids": []},
}
SECRETS = {"ad": ("bind_password",), "kea": ("password",), "opnsense": ("api_secret",)}
MAC_RE = re.compile(r"^[0-9a-f]{2}(:[0-9a-f]{2}){5}$")
notifier = None                       # wird in main.py gesetzt
_last = {"run": 0.0}
_lock = threading.Lock()


class DiscoveryError(Exception):
    pass


# --------------------------------------------------------------------------
# Einstellungen
# --------------------------------------------------------------------------

def config(db: Database) -> dict:
    cfg = json.loads(json.dumps(DEFAULTS))
    try:
        stored = json.loads(db.get_setting("discovery_config") or "{}")
    except ValueError:
        stored = {}
    for k, v in stored.items():
        if isinstance(v, dict) and isinstance(cfg.get(k), dict):
            cfg[k].update(v)
        else:
            cfg[k] = v
    return cfg


def masked(cfg: dict) -> dict:
    out = json.loads(json.dumps(cfg))
    for src, keys in SECRETS.items():
        for k in keys:
            out[src][k + "_set"] = bool(cfg[src].get(k))
            out[src].pop(k, None)
    return out


def _url(value: str, label: str) -> str:
    value = str(value or "").strip().rstrip("/")
    if value and not value.startswith(("https://", "http://")):
        raise ValueError(f"{label}: Adresse mit https:// (oder http:// im eigenen Netz) angeben")
    return value


def save_config(db: Database, data: dict, user: str) -> dict:
    """data wie config(); Geheimnisse leer = unverändert, <feld>_clear löscht."""
    cfg = config(db)
    try:
        cfg["interval_minutes"] = max(5, min(int(data.get("interval_minutes", cfg["interval_minutes"])), 1440))
    except (TypeError, ValueError):
        raise ValueError("Abgleich: Minuten als Zahl") from None
    for key in ("notify_new", "only_client_networks"):
        if key in data:
            cfg[key] = bool(data[key]) and str(data[key]).lower() not in ("0", "false", "no")
    for src in ("ad", "kea", "opnsense", "windows_dhcp"):
        d = data.get(src)
        if not isinstance(d, dict):
            continue
        conf = cfg[src]
        for key, default in DEFAULTS[src].items():
            if key not in d:
                continue
            if key in SECRETS.get(src, ()):
                if str(d[key] or ""):
                    conf[key] = str(d[key])
                continue
            if isinstance(default, bool):
                conf[key] = bool(d[key]) and str(d[key]).lower() not in ("0", "false", "no")
            elif isinstance(default, list):
                vals = d[key] if isinstance(d[key], list) else str(d[key] or "").split(",")
                conf[key] = [str(v).strip() for v in vals if str(v).strip()]
            else:
                conf[key] = str(d[key] or "").strip()
        for key in SECRETS.get(src, ()):
            if d.get(key + "_clear"):
                conf[key] = ""
    cfg["kea"]["url"] = _url(cfg["kea"]["url"], "Kea")
    cfg["opnsense"]["url"] = _url(cfg["opnsense"]["url"], "OPNsense")
    for src in ("kea", "opnsense"):
        fp = cfg[src]["fingerprint"].replace(":", "").replace(" ", "").upper()
        if fp and not re.match(r"^[0-9A-F]{64}$", fp):
            raise ValueError(f"{src}: Fingerprint = SHA-256 des Zertifikats (64 Hex-Zeichen)")
        cfg[src]["fingerprint"] = fp
    ad = cfg["ad"]
    if ad["enabled"] and not ad["use_login_ldap"] and not (ad["urls"] and ad["base_dn"]):
        raise ValueError("AD: Server (ldaps://…) und Basis-DN eintragen – oder die Verbindung der Anmeldung nutzen")
    for u in ad["urls"].split():
        if not u.startswith(("ldap://", "ldaps://")):
            raise ValueError("AD: Server als ldaps://dc1.firma.lan angeben")
    if cfg["kea"]["enabled"] and not cfg["kea"]["url"]:
        raise ValueError("Kea: Adresse des Control Agents eintragen (z. B. http://dhcp1:8000)")
    if cfg["opnsense"]["enabled"] and not (cfg["opnsense"]["url"] and cfg["opnsense"]["api_key"]
                                           and cfg["opnsense"]["api_secret"]):
        raise ValueError("OPNsense: Adresse, API-Key und Secret eintragen")
    db.set_setting("discovery_config", json.dumps(cfg))
    on = [n for n, k in (("AD", "ad"), ("Kea", "kea"), ("OPNsense", "opnsense"), ("Windows-DHCP", "windows_dhcp"))
          if cfg[k]["enabled"]]
    db.audit(user, "settings.discovery", "aktiv: " + (", ".join(on) or "keine Quelle"))
    return cfg


# --------------------------------------------------------------------------
# Hilfen
# --------------------------------------------------------------------------

def norm_mac(mac: str) -> str:
    m = re.sub(r"[^0-9a-f]", "", str(mac or "").lower())
    return ":".join(m[i:i + 2] for i in range(0, 12, 2)) if len(m) == 12 else ""


def short_name(name: str) -> str:
    return str(name or "").strip().lower().split(".")[0][:63]


def _request(url: str, method: str = "GET", body: dict | None = None, headers: dict | None = None,
             fingerprint: str = "", timeout: int = 20):
    """HTTPS/HTTP mit JSON. Mit Fingerprint: Zertifikat wird gepinnt (selbst signiert, z. B. OPNsense)."""
    u = urllib.parse.urlsplit(url)
    path = (u.path or "/") + (f"?{u.query}" if u.query else "")
    if u.scheme == "https":
        if fingerprint:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
        else:
            ctx = tlsctx.context()
        conn = http.client.HTTPSConnection(u.hostname, u.port or 443, timeout=timeout, context=ctx)
    else:
        conn = http.client.HTTPConnection(u.hostname, u.port or 80, timeout=timeout)
    data = json.dumps(body).encode() if body is not None else None
    hdrs = {"Accept": "application/json", **(headers or {})}
    if data is not None:
        hdrs["Content-Type"] = "application/json"
    try:
        conn.connect()
        if fingerprint and u.scheme == "https":
            got = hashlib.sha256(conn.sock.getpeercert(binary_form=True)).hexdigest().upper()
            if got != fingerprint:
                raise DiscoveryError(f"Zertifikat von {u.hostname} passt nicht zum Fingerprint ({got[:16]}…)")
        conn.request(method, path, body=data, headers=hdrs)
        resp = conn.getresponse()
        raw = resp.read().decode("utf-8", "replace")
    except (OSError, ssl.SSLError, http.client.HTTPException) as e:
        raise DiscoveryError(f"{u.hostname} nicht erreichbar: {e}") from None
    finally:
        conn.close()
    if resp.status in (401, 403):
        raise DiscoveryError(f"{u.hostname}: Anmeldung abgelehnt (HTTP {resp.status})")
    if resp.status >= 400:
        raise DiscoveryError(f"{u.hostname}: HTTP {resp.status} {raw[:150]}")
    try:
        return json.loads(raw) if raw.strip() else None
    except ValueError:
        raise DiscoveryError(f"{u.hostname}: keine JSON-Antwort") from None


def _basic(user: str, password: str) -> dict:
    return {"Authorization": "Basic " + base64.b64encode(f"{user}:{password}".encode()).decode()} if user else {}


def _ts(value) -> int | None:
    """Unix-Zeit aus Zahl, ISO-Text oder 'YYYY/MM/DD HH:MM:SS' (OPNsense/ISC)."""
    if value in (None, "", 0):
        return None
    if isinstance(value, (int, float)):
        return int(value)
    s = str(value).strip()
    if s.isdigit():
        return int(s)
    for fmt in ("%Y/%m/%d %H:%M:%S", "%Y-%m-%d %H:%M:%S", "%Y-%m-%dT%H:%M:%S"):
        try:
            return int(datetime.strptime(s[:19], fmt).replace(tzinfo=timezone.utc).timestamp())
        except ValueError:
            continue
    return None


def _lease(ip, mac, hostname, expires=None, vendor="") -> dict | None:
    mac = norm_mac(mac)
    ip = str(ip or "").strip()
    if not ip or not mac:
        return None
    return {"ip": ip[:45], "mac": mac, "hostname": short_name(hostname), "expires": _ts(expires),
            "vendor": str(vendor or "")[:80]}


# --------------------------------------------------------------------------
# Quellen
# --------------------------------------------------------------------------

def fetch_kea(cfg: dict) -> list[dict]:
    resp = _request(cfg["url"], "POST", {"command": "lease4-get-all", "service": ["dhcp4"]},
                    _basic(cfg.get("username", ""), cfg.get("password", "")), cfg.get("fingerprint", ""))
    first = resp[0] if isinstance(resp, list) and resp else resp or {}
    if first.get("result") not in (0, 3):                  # 3 = leer
        raise DiscoveryError(f"Kea: {first.get('text') or 'Fehler'} – ist der Hook libdhcp_lease_cmds geladen?")
    out = []
    for le in (first.get("arguments") or {}).get("leases") or []:
        if le.get("state", 0) not in (0, None):            # 1 = abgelehnt, 2 = abgelaufen
            continue
        lease = _lease(le.get("ip-address"), le.get("hw-address"), le.get("hostname"),
                       (le.get("cltt") or 0) + (le.get("valid-lft") or 0) or None)
        if lease:
            out.append(lease)
    return out


OPNSENSE_ENDPOINTS = ("/api/kea/leases4/search", "/api/dnsmasq/leases/search", "/api/dhcpv4/leases/searchLease")


def fetch_opnsense(cfg: dict) -> list[dict]:
    headers = _basic(cfg["api_key"], cfg["api_secret"])
    errors = []
    for ep in OPNSENSE_ENDPOINTS:
        try:
            resp = _request(cfg["url"] + ep, "POST", {"current": 1, "rowCount": -1, "searchPhrase": ""}, headers,
                            cfg.get("fingerprint", ""))
        except DiscoveryError as e:
            if "Anmeldung abgelehnt" in str(e) or "nicht erreichbar" in str(e) or "Zertifikat" in str(e):
                raise
            errors.append(str(e))
            continue
        rows = (resp or {}).get("rows") if isinstance(resp, dict) else None
        if rows is None:
            continue
        out = []
        for r in rows:
            if str(r.get("state") or "active") not in ("active", "", "static"):
                continue
            lease = _lease(r.get("address"), r.get("hwaddr") or r.get("mac"), r.get("hostname") or r.get("client-hostname"),
                           r.get("expire") or r.get("ends"), r.get("man") or "")
            if lease:
                out.append(lease)
        return out
    raise DiscoveryError("OPNsense: keine DHCP-Leases gefunden (Kea, Dnsmasq oder ISC-DHCP aktiv? "
                         "Rechte des API-Benutzers: „Status: DHCP leases“) " + "; ".join(errors)[:200])


def windows_leases(raw: list) -> list[dict]:
    """Leases, wie der Windows-Agent sie meldet (Get-DhcpServerv4Lease)."""
    out = []
    for r in raw if isinstance(raw, list) else []:
        if isinstance(r, dict) and str(r.get("state") or "Active").startswith("Active"):
            lease = _lease(r.get("ip"), r.get("mac"), r.get("hostname"), r.get("expires"))
            if lease:
                out.append(lease)
    return out[:20000]


def _ldap_cfg(db: Database, ad: dict) -> dict:
    if ad.get("use_login_ldap"):
        from . import auth_ext
        login = auth_ext.config(db)
        return {"ldap_urls": login["ldap_urls"], "ldap_starttls": login["ldap_starttls"], "ldap_ca": login["ldap_ca"],
                "bind_dn": login["ldap_bind_dn"], "bind_password": login["ldap_bind_password"],
                "base_dn": ad.get("base_dn") or login["ldap_user_base"], "filter": ad.get("filter")}
    return {"ldap_urls": ad["urls"], "ldap_starttls": ad["starttls"], "ldap_ca": "", "bind_dn": ad["bind_dn"],
            "bind_password": ad["bind_password"], "base_dn": ad["base_dn"], "filter": ad.get("filter")}


def fetch_ad(db: Database, ad: dict) -> list[dict]:
    """Computerkonten aus dem AD (seitenweise, nur lesend)."""
    from . import auth_ext
    lc = _ldap_cfg(db, ad)
    if not lc["ldap_urls"] or not lc["base_dn"]:
        raise DiscoveryError("AD: Server oder Basis-DN fehlt")
    try:
        conn, bound = auth_ext._connect(lc, lc["bind_dn"] or None, lc["bind_password"] or None)
    except auth_ext.AuthError as e:
        raise DiscoveryError(f"AD: {e}") from None
    if not bound:
        raise DiscoveryError("AD: Anmeldung mit dem Lesekonto fehlgeschlagen")
    attrs = ["cn", "dNSHostName", "operatingSystem", "operatingSystemVersion", "lastLogonTimestamp",
             "userAccountControl", "distinguishedName"]
    try:
        entries = conn.extend.standard.paged_search(lc["base_dn"], lc.get("filter") or "(objectCategory=computer)",
                                                    attributes=attrs, paged_size=500, generator=True)
        return ad_parse(e.get("attributes") or {} for e in entries if e.get("type") == "searchResEntry")
    except Exception as e:  # noqa: BLE001 – ldap3 wirft vielerlei
        log.exception("AD-Suche")
        raise DiscoveryError(f"AD-Suche fehlgeschlagen: {e}") from None
    finally:
        conn.unbind()


def _filetime(value) -> int | None:
    if isinstance(value, list):                      # ldap3: fehlendes Attribut = leere Liste
        value = value[0] if value else None
    if value in (None, ""):
        return None
    if isinstance(value, datetime):
        return int(value.timestamp()) if value.year > 1601 else None
    try:
        v = int(str(value))
    except (TypeError, ValueError):
        return None
    return int(v / 10_000_000 - 11644473600) if v > 0 else None


def ad_parse(entries) -> list[dict]:
    def first(v):
        return (v[0] if v else "") if isinstance(v, list) else (v or "")
    out = []
    for a in entries:
        cn = short_name(first(a.get("cn")))
        if not cn:
            continue
        try:
            uac = int(first(a.get("userAccountControl")) or 0)
        except ValueError:
            uac = 0
        os_ = " ".join(x for x in (str(first(a.get("operatingSystem"))), str(first(a.get("operatingSystemVersion"))))
                       if x).strip()
        out.append({"hostname": cn, "fqdn": str(first(a.get("dNSHostName")) or "").lower()[:255], "os": os_[:120],
                    "dn": str(first(a.get("distinguishedName")) or "")[:400], "enabled": not uac & 2,
                    "last_logon": _filetime(a.get("lastLogonTimestamp"))})
    return out


# --------------------------------------------------------------------------
# Zusammenführen
# --------------------------------------------------------------------------

def _host_maps(db: Database) -> tuple[dict, dict]:
    by_mac = {r["mac"].lower(): r["host_id"] for r in db.query(
        "SELECT DISTINCT host_id, mac FROM ip_addresses WHERE mac IS NOT NULL AND mac != ''")}
    by_name = {}
    for h in db.query("SELECT id, hostname FROM hosts"):
        by_name.setdefault(short_name(h["hostname"]), h["id"])
    return by_mac, by_name


def _sources_add(current: str, src: str) -> str:
    items = [s for s in (current or "").split(",") if s]
    if src not in items:
        items.append(src)
    return ",".join(items)


def ingest_leases(db: Database, source: str, leases: list[dict], at: int | None = None) -> list[int]:
    """DHCP-Leases einer Quelle übernehmen. Liefert die IDs neu entdeckter Geräte."""
    at = at or now()
    cfg = config(db)
    nets = clients.parse_networks(clients.config(db)["networks"])
    by_mac, by_name = _host_maps(db)
    new = []
    for le in leases:
        if cfg["only_client_networks"] and nets and not clients.in_networks(le["ip"], nets):
            continue
        row = db.one("SELECT * FROM discovered_devices WHERE mac = ?", (le["mac"],))
        if not row and le["hostname"]:                       # gleicher Rechner aus dem AD, noch ohne MAC
            row = db.one("SELECT * FROM discovered_devices WHERE hostname = ? AND mac = ''", (le["hostname"],))
        host_id = by_mac.get(le["mac"]) or by_name.get(le["hostname"])
        if row and row["mac"] and le["hostname"]:      # AD-Eintrag desselben Rechners einfließen lassen
            ad_row = db.one("SELECT * FROM discovered_devices WHERE hostname = ? AND mac = '' AND id != ?",
                            (le["hostname"], row["id"]))
            if ad_row:
                db.execute("UPDATE discovered_devices SET fqdn = ?, os = ?, ad_dn = ?, ad_enabled = ?, "
                           "ad_last_logon = ?, sources = ?, first_seen = MIN(first_seen, ?) WHERE id = ?",
                           (ad_row["fqdn"], ad_row["os"] or row["os"], ad_row["ad_dn"], ad_row["ad_enabled"],
                            ad_row["ad_last_logon"], _sources_add(row["sources"], "ad"), ad_row["first_seen"],
                            row["id"]))
                db.execute("DELETE FROM discovered_devices WHERE id = ?", (ad_row["id"],))
                row = db.one("SELECT * FROM discovered_devices WHERE id = ?", (row["id"],))
        if row:
            db.execute("UPDATE discovered_devices SET mac = ?, ip = ?, hostname = CASE WHEN ? != '' THEN ? "
                       "ELSE hostname END, vendor = CASE WHEN ? != '' THEN ? ELSE vendor END, sources = ?, "
                       "lease_expires = ?, last_seen = ?, host_id = COALESCE(?, host_id) WHERE id = ?",
                       (le["mac"], le["ip"], le["hostname"], le["hostname"], le["vendor"], le["vendor"],
                        _sources_add(row["sources"], source), le["expires"], at, host_id, row["id"]))
        else:
            cur = db.execute("INSERT INTO discovered_devices(mac, ip, hostname, vendor, sources, lease_expires, "
                             "first_seen, last_seen, host_id) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?)",
                             (le["mac"], le["ip"], le["hostname"], le["vendor"], source, le["expires"], at, at,
                              host_id))
            new.append(cur.lastrowid)
    return new


def ingest_ad(db: Database, computers: list[dict], at: int | None = None) -> list[int]:
    at = at or now()
    _, by_name = _host_maps(db)
    new, seen = [], set()
    for c in computers:
        seen.add(c["hostname"])
        rows = db.query("SELECT * FROM discovered_devices WHERE hostname = ?", (c["hostname"],))
        host_id = by_name.get(c["hostname"])
        if rows:
            for row in rows:
                db.execute("UPDATE discovered_devices SET fqdn = ?, os = CASE WHEN ? != '' THEN ? ELSE os END, "
                           "ad_dn = ?, ad_enabled = ?, ad_last_logon = ?, sources = ?, last_seen = MAX(last_seen, ?), "
                           "host_id = COALESCE(?, host_id) WHERE id = ?",
                           (c["fqdn"], c["os"], c["os"], c["dn"], 1 if c["enabled"] else 0, c["last_logon"],
                            _sources_add(row["sources"], "ad"), c["last_logon"] or row["last_seen"], host_id,
                            row["id"]))
        else:
            cur = db.execute("INSERT INTO discovered_devices(mac, hostname, fqdn, os, sources, ad_dn, ad_enabled, "
                             "ad_last_logon, first_seen, last_seen, host_id) VALUES('', ?, ?, ?, 'ad', ?, ?, ?, ?, ?, ?)",
                             (c["hostname"], c["fqdn"], c["os"], c["dn"], 1 if c["enabled"] else 0, c["last_logon"],
                              at, c["last_logon"] or at, host_id))
            new.append(cur.lastrowid)
    # aus dem AD gelöscht: Kennzeichen entfernen
    for row in db.query("SELECT id, hostname, sources FROM discovered_devices WHERE ad_dn != ''"):
        if row["hostname"] not in seen:
            db.execute("UPDATE discovered_devices SET ad_dn = '', ad_enabled = 0, sources = ? WHERE id = ?",
                       (",".join(s for s in row["sources"].split(",") if s and s != "ad"), row["id"]))
    return new


def relink(db: Database) -> None:
    """Geräte mit Hosts verknüpfen (nach neuen Agents) – über MAC oder Rechnernamen."""
    by_mac, by_name = _host_maps(db)
    for d in db.query("SELECT id, mac, hostname, host_id FROM discovered_devices"):
        hid = by_mac.get(d["mac"]) or by_name.get(d["hostname"])
        if hid != d["host_id"] and (hid or (d["host_id"] and not db.one("SELECT 1 AS x FROM hosts WHERE id = ?",
                                                                         (d["host_id"],)))):
            db.execute("UPDATE discovered_devices SET host_id = ? WHERE id = ?", (hid, d["id"]))


def link_host(db: Database, host_id: str) -> None:
    """Nach einem Agent-Bericht: passende Geräte (MAC oder Name) diesem Host zuordnen."""
    h = db.one("SELECT hostname FROM hosts WHERE id = ?", (host_id,))
    if not h:
        return
    macs = [r["mac"].lower() for r in db.query("SELECT DISTINCT mac FROM ip_addresses WHERE host_id = ? AND mac != ''",
                                               (host_id,))]
    cond = "hostname = ?" + (f" OR (mac != '' AND mac IN ({','.join('?' * len(macs))}))" if macs else "")
    db.execute(f"UPDATE discovered_devices SET host_id = ? WHERE (host_id IS NULL OR host_id != ?) AND ({cond})",
               (host_id, host_id, short_name(h["hostname"]), *macs))


def ad_match(db: Database, hostname: str) -> bool:
    """Steht ein aktiviertes Computerkonto mit diesem Namen im AD (letzter Abgleich)?"""
    return bool(db.one("SELECT 1 AS x FROM discovered_devices WHERE hostname = ? AND ad_dn != '' AND ad_enabled = 1",
                       (short_name(hostname),)))


# --------------------------------------------------------------------------
# Ablauf
# --------------------------------------------------------------------------

def _record(db: Database, source: str, ok: bool, count: int, error: str = "") -> None:
    db.execute("INSERT OR REPLACE INTO discovery_sources(source, last_run, ok, count, error) VALUES(?, ?, ?, ?, ?)",
               (source, now(), 1 if ok else 0, count, error[:300]))


def run(db: Database, fetchers: dict | None = None) -> dict:
    """Alle eingeschalteten Quellen abgleichen. fetchers: zum Testen austauschbar."""
    cfg = config(db)
    f = {"ad": lambda: fetch_ad(db, cfg["ad"]), "kea": lambda: fetch_kea(cfg["kea"]),
         "opnsense": lambda: fetch_opnsense(cfg["opnsense"]), **(fetchers or {})}
    result, new = {}, []
    first_ever = not db.one("SELECT 1 AS x FROM discovered_devices LIMIT 1")
    for src in ("ad", "kea", "opnsense"):
        if not cfg[src]["enabled"]:
            continue
        try:
            data = f[src]()
            new += ingest_ad(db, data) if src == "ad" else ingest_leases(db, src, data)
            _record(db, src, True, len(data))
            result[src] = {"ok": True, "count": len(data)}
        except (DiscoveryError, OSError, ValueError) as e:
            _record(db, src, False, 0, str(e))
            result[src] = {"ok": False, "error": str(e)}
    relink(db)
    _notify(db, cfg, new, first_ever)
    result["new"] = len(new)
    return result


def ingest_windows_report(db: Database, host: dict, raw: list) -> int:
    """Leases vom Windows-Agent eines ausgewählten DHCP-Servers übernehmen."""
    cfg = config(db)
    if not cfg["windows_dhcp"]["enabled"] or host["id"] not in cfg["windows_dhcp"]["host_ids"]:
        return 0
    leases = windows_leases(raw)
    first_ever = not db.one("SELECT 1 AS x FROM discovered_devices LIMIT 1")
    new = ingest_leases(db, f"windows:{short_name(host.get('hostname'))}", leases)
    _record(db, f"windows:{short_name(host.get('hostname'))}", True, len(leases))
    relink(db)
    _notify(db, cfg, new, first_ever)
    return len(new)


def wants_dhcp(db: Database, host_id: str) -> bool:
    cfg = config(db)["windows_dhcp"]
    return bool(cfg["enabled"] and host_id in cfg["host_ids"])


def _notify(db: Database, cfg: dict, new_ids: list[int], first_ever: bool) -> None:
    """Neue Geräte ohne Agent melden – nicht beim allerersten Abgleich (sonst das ganze Netz auf einmal)."""
    if not new_ids or first_ever or not cfg["notify_new"] or not notifier:
        return
    rows = db.query(f"SELECT * FROM discovered_devices WHERE id IN ({','.join('?' * len(new_ids))}) "
                    "AND host_id IS NULL AND status = 'new'", tuple(new_ids))
    if rows:
        lines = [f"{r['hostname'] or '?'}  {r['ip'] or ''}  {r['mac'] or ''}  {r['os'] or r['vendor'] or ''}".strip()
                 for r in rows[:20]]
        notifier.emit("device_discovered", f"{len(rows)} neue(s) Gerät(e) im Netz ohne Agent",
                      "\n    ".join(lines) + ("\n    …" if len(rows) > 20 else "")
                      + "\n    Details: Hosts → Gefundene Geräte")


def devices(db: Database, flt: str = "") -> list[dict]:
    sql = ("SELECT d.*, h.hostname AS host_name, h.role AS host_role FROM discovered_devices d "
           "LEFT JOIN hosts h ON h.id = d.host_id")
    where = {"": "", "unmanaged": " WHERE d.host_id IS NULL AND d.status = 'new'",
             "managed": " WHERE d.host_id IS NOT NULL", "ignored": " WHERE d.status = 'ignored'",
             "foreign": " WHERE d.status = 'foreign'",
             "ad": " WHERE d.ad_dn != '' AND d.host_id IS NULL AND d.status = 'new'"}.get(flt, "")
    return db.query(sql + where + " ORDER BY d.host_id IS NOT NULL, d.status != 'new', d.last_seen DESC")


def set_status(db: Database, device_id: int, status: str, note: str, user: str) -> None:
    if status not in STATUSES:
        raise ValueError("Status: new, ignored oder foreign")
    d = db.one("SELECT hostname, ip FROM discovered_devices WHERE id = ?", (device_id,))
    if not d:
        raise ValueError("Gerät nicht gefunden")
    db.execute("UPDATE discovered_devices SET status = ?, note = ? WHERE id = ?", (status, note[:200], device_id))
    db.audit(user, "discovery.status", f"{d['hostname'] or d['ip']}: {status}")


def scheduled_task(db: Database):
    def tick(now_ts: float) -> None:
        cfg = config(db)
        if not any(cfg[s]["enabled"] for s in ("ad", "kea", "opnsense")):
            return
        if now_ts - _last["run"] < cfg["interval_minutes"] * 60:
            return
        _last["run"] = now_ts

        def go():
            if not _lock.acquire(blocking=False):
                return
            try:
                run(db)
            except Exception:  # noqa: BLE001
                log.exception("Geräte-Erkennung")
            finally:
                _lock.release()
        threading.Thread(target=go, name="discovery", daemon=True).start()
    return tick


def run_now(db: Database) -> dict:
    with _lock:
        _last["run"] = time.time()
        return run(db)
