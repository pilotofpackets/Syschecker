"""Server und Clients: Rolle je Host und die Regeln für Clients (Arbeitsplätze, Laptops – nicht immer an).

Rolle automatisch (in dieser Reihenfolge, „von Hand“ gesetzte Rollen gewinnen immer):
1. Windows-Server-Edition -> Server
2. über ein Client-Token registriert (GPO-Skript, SSH-Push) -> Client
3. einer Proxmox-VM zugeordnet -> Server
4. Windows-Client-Edition (Windows 10/11) -> Client
5. Adresse in einem der Client-Netze -> Client
6. sonst Server

Für Clients gilt: keine Offline-Meldung und kein Ping (Status „nicht verbunden“ statt „offline“), Meldung erst,
wenn sie sich N Tage nicht gemeldet haben („verwaist“, Standard 30). Jobs warten nicht auf Wartungsfenster, sondern
gehen raus, sobald der Client sich meldet – nach N Tagen ohne Abholung verfallen sie. Neustarts bekommen eine
Vorwarnung (Mindestverzögerung). Der Proxmox-Teil ist ausgeblendet.
"""

from __future__ import annotations

import ipaddress
import json
import logging
import time

from .db import Database, now

log = logging.getLogger("syschecker.clients")
ROLES = {"server": "Server", "client": "Client"}
DEFAULTS = {"networks": "", "orphan_days": 30, "job_days": 14, "reboot_warn": 10, "auto_agent_update": True,
            "ad_auto_approve": True, "reconnect_delay": 5}
notifier = None                       # wird in main.py gesetzt
_last = {"run": 0.0}


def config(db: Database) -> dict:
    cfg = dict(DEFAULTS)
    try:
        cfg.update(json.loads(db.get_setting("client_config") or "{}"))
    except ValueError:
        pass
    return cfg


def parse_networks(text: str) -> list:
    nets = []
    for part in str(text or "").replace(",", "\n").split():
        try:
            nets.append(ipaddress.ip_network(part.strip(), strict=False))
        except ValueError:
            raise ValueError(f"Ungültiges Netz: {part.strip()} (z. B. 10.20.0.0/16)") from None
    return nets


def save_config(db: Database, data: dict, user: str) -> dict:
    cfg = config(db)
    if "networks" in data:
        nets = parse_networks(data["networks"])
        cfg["networks"] = "\n".join(str(n) for n in nets)
    for key, low, high in (("orphan_days", 1, 365), ("job_days", 1, 90), ("reboot_warn", 0, 120),
                           ("reconnect_delay", 0, 120)):
        if key in data and str(data[key]).strip() != "":
            try:
                value = int(data[key])
            except (TypeError, ValueError):
                raise ValueError(f"{key}: Zahl erwartet") from None
            if not low <= value <= high:
                raise ValueError(f"{key}: {low}–{high}")
            cfg[key] = value
    for key in ("auto_agent_update", "ad_auto_approve"):
        if key in data:
            cfg[key] = str(data[key]).lower() not in ("", "0", "false", "no", "none")
    db.set_setting("client_config", json.dumps(cfg))
    db.audit(user, "settings.clients", f"Netze: {cfg['networks'].replace(chr(10), ', ') or '–'}, "
                                       f"verwaist nach {cfg['orphan_days']} Tagen")
    recompute_all(db)
    return cfg


def in_networks(address: str, nets: list) -> bool:
    try:
        ip = ipaddress.ip_address(str(address or "").split("%")[0])
    except ValueError:
        return False
    return any(ip in n for n in nets if n.version == ip.version)


def auto_approve_reason(db: Database, hostname: str, remote: str) -> str:
    """Client-Token: '' = automatisch freigeben, sonst der Grund, warum ein Admin freigeben muss."""
    from . import discovery
    cfg = config(db)
    if not cfg["ad_auto_approve"]:
        return "automatische Freigabe ist aus"
    if not discovery.ad_match(db, hostname):
        return f"{hostname} steht nicht (aktiviert) im AD – AD-Abgleich eingerichtet?"
    nets = parse_networks(cfg["networks"])
    if nets and not in_networks(remote, nets):
        return f"Anfrage von {remote or '?'} kommt nicht aus einem Client-Netz"
    return ""


def is_client(host: dict | None) -> bool:
    return (host or {}).get("role") == "client"


def auto_role(db: Database, host: dict, nets: list | None = None) -> str:
    facts = host.get("facts") or {}
    if isinstance(host.get("facts_json"), str):
        try:
            facts = json.loads(host["facts_json"] or "{}")
        except ValueError:
            facts = {}
    if host.get("os_id") == "macos":                  # macOS gibt es nur als Client
        return "client"
    edition = str(((facts.get("windows") or {}).get("edition")) or host.get("os_pretty") or "")
    if host.get("os_id") == "windows" and "Server" in edition:
        return "server"
    if host.get("enrolled_as") == "client":
        return "client"
    if db.one("SELECT 1 AS x FROM proxmox_vms WHERE host_id = ? LIMIT 1", (host["id"],)):
        return "server"
    if host.get("os_id") == "windows" and edition:
        return "client"
    nets = nets if nets is not None else parse_networks(config(db)["networks"])
    if nets:
        addrs = [host.get("primary_ip") or ""] + [r["address"] for r in db.query(
            "SELECT address FROM ip_addresses WHERE host_id = ?", (host["id"],))]
        if any(in_networks(a, nets) for a in addrs if a):
            return "client"
    return "server"


def update_role(db: Database, host_id: str, nets: list | None = None) -> str:
    h = db.one("SELECT id, role, role_manual, enrolled_as, os_id, os_pretty, primary_ip, facts_json FROM hosts "
               "WHERE id = ?", (host_id,))
    if not h:
        return ""
    if h["role_manual"]:
        return h["role"]
    role = auto_role(db, h, nets)
    if role != h["role"]:
        db.execute("UPDATE hosts SET role = ? WHERE id = ?", (role, host_id))
    return role


def recompute_all(db: Database) -> None:
    nets = parse_networks(config(db)["networks"])
    for h in db.query("SELECT id FROM hosts"):
        update_role(db, h["id"], nets)


def set_role(db: Database, host_id: str, role: str, user: str) -> str:
    """role = server | client | auto (wieder automatisch bestimmen)."""
    if role not in (*ROLES, "auto"):
        raise ValueError("Rolle: server, client oder auto")
    if role == "server" and (db.one("SELECT os_id FROM hosts WHERE id = ?", (host_id,)) or {}).get("os_id") == "macos":
        raise ValueError("macOS wird nur als Client geführt")
    if role == "auto":
        db.execute("UPDATE hosts SET role_manual = 0 WHERE id = ?", (host_id,))
        role = update_role(db, host_id)
    else:
        db.execute("UPDATE hosts SET role = ?, role_manual = 1 WHERE id = ?", (role, host_id))
    db.audit(user, "host.role", f"{host_id}: {role}")
    return role


# --------------------------------------------------------------------------
# Laufende Regeln
# --------------------------------------------------------------------------

def adjust_job(host: dict, job: dict, cfg: dict) -> dict:
    """Beim Ausliefern an einen Client: Neustart mit Vorwarnung (Mindestverzögerung)."""
    if is_client(host) and job["type"] == "reboot" and cfg.get("reboot_warn"):
        params = dict(job.get("params") or {})
        params["delay_minutes"] = max(int(params.get("delay_minutes") or 0), int(cfg["reboot_warn"]))
        job = dict(job, params=params)
    return job


def auto_agent_update(db: Database, host: dict, settings) -> int | None:
    """Clients: neue signierte Agent-Version automatisch einspielen (einmal je Version, kein Doppel-Job)."""
    from . import signing
    if not is_client(host) or not config(db)["auto_agent_update"]:
        return None
    release = signing.release_for(settings, host)
    if signing.update_state(host, release) != "outdated":
        return None
    if db.one("SELECT 1 AS x FROM jobs WHERE host_id = ? AND type = 'agent_update' AND status IN "
              "('pending', 'running', 'draft')", (host["id"],)):
        return None
    if db.one("SELECT 1 AS x FROM jobs WHERE host_id = ? AND type = 'agent_update' AND status = 'failed' AND "
              "created_at > ?", (host["id"], now() - 86400)):
        return None                              # fehlgeschlagen: höchstens ein Versuch am Tag
    job_id = db.create_job(host["id"], "agent_update", {}, created_by="automatisch (Client)", immediate=True)
    log.info("Agent-Update für Client %s auf %s", host.get("hostname"), release.get("version"))
    return job_id


def orphans(db: Database, at: float | None = None) -> list[dict]:
    limit = (at or time.time()) - config(db)["orphan_days"] * 86400
    return db.query("SELECT id, hostname, os_pretty, last_seen FROM hosts WHERE role = 'client' "
                    "AND last_report IS NOT NULL AND last_seen < ? ORDER BY last_seen", (int(limit),))


def stats(db: Database, offline_after: int, at: float | None = None) -> dict:
    at = at or time.time()
    cfg = config(db)
    rows = db.query("SELECT last_seen, security_count, update_count, reboot_required, vuln_count, os_id "
                    "FROM hosts WHERE role = 'client' AND last_report IS NOT NULL")
    return {
        "total": len(rows),
        "connected": sum(1 for r in rows if at - (r["last_seen"] or 0) <= offline_after),
        "seen_24h": sum(1 for r in rows if at - (r["last_seen"] or 0) <= 86400),
        "orphaned": sum(1 for r in rows if at - (r["last_seen"] or 0) > cfg["orphan_days"] * 86400),
        "security": sum(1 for r in rows if r["security_count"]),
        "vulns": sum(1 for r in rows if r["vuln_count"]),
        "reboot": sum(1 for r in rows if r["reboot_required"]),
        "windows": sum(1 for r in rows if r["os_id"] == "windows"),
        "macos": sum(1 for r in rows if r["os_id"] == "macos"),
        "pending": db.one("SELECT COUNT(*) AS n FROM pending_hosts")["n"],
    }


def check(db: Database, at: float | None = None) -> dict:
    """Verwaiste Clients melden (einmal, bis sie sich wieder melden) und alte Client-Jobs verfallen lassen."""
    at = at or time.time()
    cfg = config(db)
    found = 0
    for h in orphans(db, at):
        if db.execute("UPDATE hosts SET orphan_notified = 1 WHERE id = ? AND orphan_notified = 0",
                      (h["id"],)).rowcount and notifier:
            days = (at - h["last_seen"]) / 86400
            notifier.emit("client_orphaned", f"{h['hostname']}: Client seit {days:.0f} Tagen nicht gemeldet",
                          "Ausgemustert? Dann in syschecker löschen. Sonst prüfen, ob der Agent läuft "
                          "(VPN, geplante Aufgabe/Dienst).", h)
        found += 1
    db.execute("UPDATE hosts SET orphan_notified = 0 WHERE orphan_notified = 1 AND last_seen >= ?",
               (int(at - cfg["orphan_days"] * 86400),))
    expired = db.execute(
        "UPDATE jobs SET status = 'cancelled', finished_at = ?, output = 'abgelaufen: Client hat den Job nicht "
        "innerhalb von ' || ? || ' Tagen abgeholt' WHERE status = 'pending' AND created_at < ? AND host_id IN "
        "(SELECT id FROM hosts WHERE role = 'client')",
        (now(), cfg["job_days"], int(at - cfg["job_days"] * 86400))).rowcount
    return {"orphans": found, "expired_jobs": expired}


def reconnect_wait(db: Database, host: dict, job: dict, at: float | None = None) -> int | None:
    """Client war offline, als der Job fällig wurde (Zeitplan, Rollout …): erst N Minuten nach dem Wiederkommen
    ausliefern – Anmeldung, WLAN/VPN und Start sollen erst durch sein. -> Startzeitpunkt oder None (sofort).
    Gilt nicht für „sofort“-Aufträge."""
    if host.get("role") != "client" or job.get("immediate"):
        return None
    delay = int(config(db).get("reconnect_delay") or 0) * 60
    row = db.one("SELECT online_since FROM hosts WHERE id = ?", (host["id"],)) or {}
    since = row.get("online_since")
    if not delay or not since or not job.get("created_at") or int(job["created_at"]) >= int(since):
        return None                       # Job entstand, während der Client online war
    start = int(since) + delay
    return start if (at or time.time()) < start else None


def scheduled_task(db: Database):
    def tick(now_ts: float) -> None:
        if now_ts - _last["run"] < 3600:
            return
        _last["run"] = now_ts
        try:
            check(db, now_ts)
        except Exception:  # noqa: BLE001
            log.exception("Client-Prüfung")
    return tick
