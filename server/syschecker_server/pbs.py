"""Proxmox Backup Server (PBS) überwachen – direkt über seine API, nur lesend.

Je Backup Server (Adresse, API-Token mit der Rolle „Audit“, Zertifikats-Fingerprint) liest syschecker zusammen mit
der Proxmox-Überwachung (alle 5 Minuten, auf Knopfdruck sofort):
- ``/version``, ``/nodes/localhost/status``: Version, CPU, RAM, Systemplatte, Laufzeit
- ``/status/datastore-usage``: Belegung je Datastore und die Prognose von PBS („voll am …“)
- ``/admin/datastore/{store}/namespace`` und ``…/snapshots``: alle Sicherungen mit Prüf-Status (Verify)
- ``/admin/verify``, ``/admin/gc``, ``/admin/sync``: Stand der Prüf-, Aufräum- und Sync-Aufträge

Daraus entstehen Probleme mit stabilem Schlüssel (Datastore voll, Prüfung fehlgeschlagen, Auftrag mit Fehler,
VM seit Tagen nicht gesichert …). Neue und behobene Probleme meldet syschecker wie die Proxmox-Probleme
(Ereignisse „proxmox_problem“ / „proxmox_ok“).
"""

from __future__ import annotations

import json
import re
import time
from urllib.parse import quote, urlsplit

from . import proxmox
from .db import Database
from .plural import count as pl_count

DEFAULT_CONFIG = {"url": "", "token_id": "", "token_secret": "", "tls_mode": "fingerprint", "fingerprint": "",
                  "ca_pem": "", "stale_days": 2}
TOKEN_RE = re.compile(r"^[A-Za-z0-9._-]+@[A-Za-z0-9._-]+![A-Za-z0-9._-]+$")
FP_RE = re.compile(r"^([0-9A-F]{2}:){31}[0-9A-F]{2}$")
UNVERIFIED_DAYS = 7          # ungeprüfte Sicherung älter als das -> Hinweis (nur wenn es einen Prüfauftrag gibt)
ACTIVE_DAYS = 30             # Gruppen ohne Sicherung seit so vielen Tagen gelten als stillgelegt (keine Warnung)
MAX_SNAPSHOTS = 20000        # Schutz vor sehr großen Antworten


class PbsClient(proxmox.ProxmoxClient):
    DEFAULT_PORT = 8007

    def _auth(self) -> str:
        return f"PBSAPIToken={self.cfg['token_id']}:{self.cfg['token_secret']}"


# --------------------------------------------------------------------------
# Gespeicherte Server
# --------------------------------------------------------------------------

def _row(r: dict) -> dict:
    cfg = dict(DEFAULT_CONFIG)
    cfg.update(json.loads(r.get("config_json") or "{}"))
    return dict(cfg, id=r["id"], name=r["name"])


def list_servers(db: Database) -> list[dict]:
    return [_row(r) for r in db.query("SELECT * FROM pbs_servers ORDER BY name")]


def get_server(db: Database, sid) -> dict | None:
    r = db.one("SELECT * FROM pbs_servers WHERE id = ?", (int(sid),)) if str(sid).isdigit() else None
    return _row(r) if r else None


def masked(s: dict) -> dict:
    out = {k: v for k, v in s.items() if k not in ("token_secret", "ca_pem")}
    out["token_secret_set"] = bool(s.get("token_secret"))
    return out


def clean(form: dict, old: dict | None = None) -> dict:
    """Formular/API prüfen -> Konfiguration. Ein leeres Token-Geheimnis behält das gespeicherte."""
    old = old or {}
    name = str(form.get("name") or "").strip()[:60]
    if not re.match(r"^[\w .()-]{1,60}$", name):
        raise ValueError("Name: Buchstaben, Ziffern, Leerzeichen, . _ - ( )")
    url = str(form.get("url") or "").strip().rstrip("/")
    if url and "://" not in url:
        url = "https://" + url
    parts = urlsplit(url)
    if parts.scheme != "https" or not parts.hostname or parts.path not in ("", "/"):
        raise ValueError("Adresse: https://backup-server:8007")
    if not parts.port:
        url = f"https://{parts.hostname if ':' not in parts.hostname else '[' + parts.hostname + ']'}:8007"
    token_id = str(form.get("token_id") or "").strip()
    if not TOKEN_RE.match(token_id):
        raise ValueError("Token-ID wie benutzer@pbs!syschecker")
    secret = str(form.get("token_secret") or "").strip() or old.get("token_secret") or ""
    if not re.match(r"^[0-9a-fA-F-]{8,64}$", secret):
        raise ValueError("Token-Geheimnis fehlt (wird beim Anlegen des Tokens einmal angezeigt)")
    fp = str(form.get("fingerprint") or "").strip().upper().replace(" ", "")
    if fp and not FP_RE.match(fp):
        raise ValueError("Fingerprint: 32 Hex-Paare mit Doppelpunkt (Dashboard des PBS → „Fingerprint anzeigen“)")
    try:
        stale = int(form.get("stale_days") or old.get("stale_days") or 2)
    except ValueError:
        raise ValueError("Tage ohne Sicherung: Zahl")
    if not 1 <= stale <= 60:
        raise ValueError("Tage ohne Sicherung: 1–60")
    return {"name": name, "url": url, "token_id": token_id, "token_secret": secret, "tls_mode": "fingerprint",
            "fingerprint": fp, "ca_pem": "", "stale_days": stale}


def fetch_fingerprint(cfg: dict) -> str:
    """Fingerprint des Server-Zertifikats (zum Vergleichen mit dem Dashboard des PBS)."""
    return PbsClient(dict(cfg, fingerprint=""), timeout=10).peer_fingerprint()


def save(db: Database, cfg: dict, sid: int | None = None) -> int:
    data = {k: cfg.get(k, v) for k, v in DEFAULT_CONFIG.items()}
    if sid:
        db.execute("UPDATE pbs_servers SET name = ?, config_json = ? WHERE id = ?", (cfg["name"], json.dumps(data), sid))
        return int(sid)
    return int(db.execute("INSERT INTO pbs_servers(name, config_json, created_at) VALUES(?, ?, ?)",
                          (cfg["name"], json.dumps(data), int(time.time()))).lastrowid)


def delete(db: Database, sid: int) -> None:
    db.execute("DELETE FROM pbs_servers WHERE id = ?", (sid,))
    db.execute("DELETE FROM pbs_health WHERE server_id = ?", (sid,))


def suggestions(db: Database) -> list[dict]:
    """Backup Server, die in Proxmox als Storage eingetragen sind (Adresse und Fingerprint zum Übernehmen)."""
    out, seen = [], {(urlsplit(s["url"]).hostname or "").lower() for s in list_servers(db)}
    for c in proxmox.list_clusters(db):
        if not proxmox.configured(c):
            continue
        try:
            storages = proxmox.ProxmoxClient(c, timeout=5).request("GET", "/storage") or []
        except (proxmox.ProxmoxError, OSError):
            continue
        for st in storages:
            host = str(st.get("server") or "")
            if st.get("type") != "pbs" or not host or host.lower() in seen:
                continue
            seen.add(host.lower())
            port = int(st.get("port") or 8007)
            out.append({"name": f"PBS {host}", "url": f"https://{host}:{port}",
                        "fingerprint": str(st.get("fingerprint") or "").upper(), "storage": st.get("storage"),
                        "datastore": st.get("datastore"), "cluster": c["name"]})
    return out


# --------------------------------------------------------------------------
# Abfrage und Bewertung
# --------------------------------------------------------------------------

def _try(fn, default=None):
    try:
        return fn()
    except proxmox.ProxmoxError:
        return default


def collect(client: PbsClient, names: dict | None = None, at: float | None = None) -> dict:
    """Rohdaten eines Backup Servers, schon zusammengefasst (Snapshots nur als Summen und je Gruppe)."""
    at = at or time.time()
    names = names or {}
    version = client.request("GET", "/version") or {}           # erster Aufruf: Fehler = nicht erreichbar
    node = _try(lambda: client.request("GET", "/nodes/localhost/status"), {}) or {}
    usage = _try(lambda: client.request("GET", "/status/datastore-usage"), []) or []
    verify = _try(lambda: client.request("GET", "/admin/verify"), []) or []
    gc = _try(lambda: client.request("GET", "/admin/gc"), []) or []
    sync = _try(lambda: client.request("GET", "/admin/sync"), []) or []
    stores = []
    for u in usage:
        store = u.get("store")
        if not store:
            continue
        total, used = int(u.get("total") or 0), int(u.get("used") or 0)
        full = u.get("estimated-full-date")
        d = {"store": store, "total": total, "used": used, "avail": int(u.get("avail") or 0),
             "pct": round(used / total * 100, 1) if total else None, "error": str(u.get("error") or ""),
             "full_days": round((int(full) - at) / 86400) if isinstance(full, (int, float)) and full > at else None}
        snaps = []
        if not d["error"]:
            namespaces = _try(lambda: client.request("GET", f"/admin/datastore/{quote(store)}/namespace"), None)
            for ns in [n.get("ns", "") for n in namespaces or []] or [""]:
                q = f"?ns={quote(ns)}" if ns else ""
                for sn in _try(lambda: client.request("GET", f"/admin/datastore/{quote(store)}/snapshots{q}"), []) or []:
                    snaps.append(dict(sn, ns=ns))
                    if len(snaps) >= MAX_SNAPSHOTS:
                        break
        d.update(_summarize(snaps, names, at))
        stores.append(d)
    gc_by = {g.get("store"): g for g in gc}
    for d in stores:
        g = gc_by.get(d["store"]) or {}
        d["gc"] = {"state": str(g.get("last-run-state") or ""), "end": g.get("last-run-endtime"),
                   "next": g.get("next-run"), "removed": g.get("removed-bytes"), "pending": g.get("pending-bytes")}
    job = lambda j: {"id": j.get("id"), "store": j.get("store"), "state": str(j.get("last-run-state") or ""),  # noqa: E731
                     "end": j.get("last-run-endtime"), "next": j.get("next-run"), "schedule": j.get("schedule") or "",
                     "remote": j.get("remote") or "", "remote_store": j.get("remote-store") or ""}
    mem = node.get("memory") or {}
    root = node.get("root") or {}
    return {"version": version.get("version") or "", "release": version.get("release") or "",
            "node": {"cpu": node.get("cpu"), "mem_used": mem.get("used"), "mem_total": mem.get("total"),
                     "root_used": root.get("used"), "root_total": root.get("total"), "uptime": node.get("uptime"),
                     "load": (node.get("loadavg") or [None])[0]},
            "datastores": stores, "verify_jobs": [job(j) for j in verify], "sync_jobs": [job(j) for j in sync]}


def _summarize(snaps: list[dict], names: dict, at: float) -> dict:
    groups: dict[str, dict] = {}
    ok = failed = unverified = 0
    oldest_unverified = None
    for sn in snaps:
        state = ((sn.get("verification") or {}).get("state") or "")
        t = int(sn.get("backup-time") or 0)
        if state == "ok":
            ok += 1
        elif state == "failed":
            failed += 1
        else:
            unverified += 1
            oldest_unverified = t if oldest_unverified is None else min(oldest_unverified, t)
        key = f"{sn.get('ns') + '/' if sn.get('ns') else ''}{sn.get('backup-type')}/{sn.get('backup-id')}"
        g = groups.setdefault(key, {"group": key, "type": sn.get("backup-type"), "id": str(sn.get("backup-id")),
                                    "ns": sn.get("ns") or "", "count": 0, "last": 0, "last_state": "", "size": 0,
                                    "failed": 0, "name": names.get(str(sn.get("backup-id")), "")
                                    if sn.get("backup-type") in ("vm", "ct") else ""})
        g["count"] += 1
        g["failed"] += state == "failed"
        if t >= g["last"]:
            g["last"], g["last_state"], g["size"] = t, state, int(sn.get("size") or 0)
            g["comment"] = sn.get("comment") or ""
    return {"snapshots": len(snaps), "verified_ok": ok, "verify_failed": failed, "unverified": unverified,
            "oldest_unverified_days": round((at - oldest_unverified) / 86400) if oldest_unverified else None,
            "groups": sorted(groups.values(), key=lambda g: (g["last"], g["group"]))}


def evaluate(data: dict, cfg: dict, stale_days: int, at: float | None = None) -> list[dict]:
    """Probleme mit stabilem Schlüssel (für Meldungen bei neu/behoben)."""
    at = at or time.time()
    issues: list[dict] = []

    def add(key, severity, message):
        issues.append({"key": key, "severity": severity, "message": message})
    verified_stores = {j["store"] for j in data.get("verify_jobs") or []}
    for d in data.get("datastores") or []:
        s = d["store"]
        if d["error"]:
            add(f"ds:{s}", "critical", f"Datastore {s}: {d['error']}")
            continue
        if d["pct"] is not None and d["pct"] >= cfg["storage_crit"]:
            add(f"ds:{s}:full", "critical", f"Datastore {s} zu {d['pct']:.0f} % voll")
        elif d["pct"] is not None and d["pct"] >= cfg["storage_warn"]:
            add(f"ds:{s}:full", "warning", f"Datastore {s} zu {d['pct']:.0f} % voll")
        if d["full_days"] is not None and d["full_days"] <= cfg["forecast_days"]:
            add(f"ds:{s}:forecast", "warning", f"Datastore {s} ist in etwa {d['full_days']} Tagen voll")
        if d["verify_failed"]:
            bad = [g["group"] + (f" ({g['name']})" if g["name"] else "") for g in d["groups"] if g["failed"]]
            add(f"ds:{s}:verify", "critical", f"Datastore {s}: {pl_count(d['verify_failed'], 'Sicherung|Sicherungen')} haben die Prüfung "
                f"nicht bestanden – {', '.join(bad[:5])}")
        if s not in verified_stores and d["snapshots"]:
            add(f"ds:{s}:noverify", "info", f"Datastore {s}: kein Prüfauftrag (Verify) – Sicherungen werden nie geprüft")
        elif d["oldest_unverified_days"] is not None and d["oldest_unverified_days"] > UNVERIFIED_DAYS:
            add(f"ds:{s}:unverified", "info", f"Datastore {s}: {pl_count(d['unverified'], 'Sicherung|Sicherungen')} noch nicht geprüft, "
                f"die älteste seit {d['oldest_unverified_days']} Tagen")
        if d["gc"]["state"] and d["gc"]["state"] != "ok":
            add(f"ds:{s}:gc", "warning", f"Datastore {s}: Aufräumen (Garbage Collection) mit Fehler – {d['gc']['state']}")
        for g in d["groups"]:
            age = (at - g["last"]) / 86400 if g["last"] else None
            if age is not None and stale_days < age <= ACTIVE_DAYS and g["type"] in ("vm", "ct"):
                add(f"grp:{s}:{g['group']}", "warning", f"{g['group']}{' (' + g['name'] + ')' if g['name'] else ''}: "
                    f"letzte Sicherung vor {age:.0f} Tagen (Datastore {s})")
    for kind, label in (("verify_jobs", "Prüfauftrag"), ("sync_jobs", "Sync-Auftrag")):
        for j in data.get(kind) or []:
            if j["state"] and j["state"] != "ok":
                add(f"{kind}:{j['id']}", "warning", f"{label} {j['id']} ({j['store']}): letzter Lauf mit Fehler – {j['state']}")
    return issues


def _vm_names(db: Database) -> dict[str, str]:
    return {str(r["vmid"]): r["name"] for r in db.query("SELECT vmid, name FROM proxmox_vms") if r["name"]}


def check_server(db: Database, server: dict, client=None, at: float | None = None, notifier=None) -> dict:
    """Einen Backup Server prüfen, speichern, Änderungen melden. -> {data, issues, error}"""
    from . import pvemon
    at = at or time.time()
    cfg = pvemon.config(db)
    prev = db.one("SELECT issues_json FROM pbs_health WHERE server_id = ?", (server["id"],))
    prev_issues = {i["key"]: i for i in json.loads((prev or {}).get("issues_json") or "[]")}
    try:
        client = client or PbsClient(server, timeout=20)
        data, error = collect(client, _vm_names(db), at), ""
    except (proxmox.ProxmoxError, OSError) as e:
        data, error = {"datastores": [], "verify_jobs": [], "sync_jobs": []}, str(e)[:300]
    issues = evaluate(data, cfg, int(server.get("stale_days") or 2), at) if not error else \
        [{"key": "api", "severity": "critical", "message": f"Backup Server nicht erreichbar: {error}"}]
    db.execute("INSERT OR REPLACE INTO pbs_health(server_id, data_json, issues_json, checked_at, error) "
               "VALUES(?, ?, ?, ?, ?)", (server["id"], json.dumps(data), json.dumps(issues), int(at), error))
    notifier = notifier or pvemon.notifier
    if notifier and prev is not None:          # beim ersten Lauf nicht mit Altlasten fluten
        now_keys = {i["key"]: i for i in issues if i["severity"] != "info"}
        for key, i in now_keys.items():
            if key not in prev_issues or prev_issues[key]["severity"] != i["severity"]:
                notifier.emit("proxmox_problem", f"PBS {server['name']}: {i['message']}", "Details: Proxmox → Zustand")
        for key, i in prev_issues.items():
            if i["severity"] != "info" and key not in now_keys:
                notifier.emit("proxmox_ok", f"PBS {server['name']}: behoben – {i['message']}")
    return {"data": data, "issues": issues, "error": error}


def check_all(db: Database) -> dict:
    return {s["name"]: check_server(db, s) for s in list_servers(db) if s.get("token_secret")}


def overview(db: Database) -> list[dict]:
    rows = {r["server_id"]: r for r in db.query("SELECT * FROM pbs_health")}
    out = []
    for s in list_servers(db):
        r = rows.get(s["id"])
        out.append(dict(masked(s), checked_at=r["checked_at"] if r else None, error=r["error"] if r else "",
                        data=json.loads(r["data_json"]) if r else None,
                        issues=json.loads(r["issues_json"]) if r else []))
    return out


def problem_count(db: Database) -> int:
    return sum(1 for r in db.query("SELECT issues_json FROM pbs_health")
               for i in json.loads(r["issues_json"] or "[]") if i["severity"] != "info")


def vm_backup_state(db: Database, vmid) -> list[dict]:
    """Sicherungen einer VM auf den Backup Servern: [{server, store, last, last_state, count, failed}]."""
    out = []
    for s in overview(db):
        for d in (s["data"] or {}).get("datastores") or []:
            for g in d.get("groups") or []:
                if g["type"] in ("vm", "ct") and g["id"] == str(vmid):
                    out.append({"server": s["name"], "store": d["store"], "ns": g["ns"], "last": g["last"],
                                "last_state": g["last_state"], "count": g["count"], "failed": g["failed"]})
    return out
