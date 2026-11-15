"""Metriken für Prometheus/Grafana: ``GET /api/v1/metrics`` im Text-Format (exposition format 0.0.4).

Nur mit API-Token (ab Rolle Betrachter): ``Authorization: Bearer <token>``. Alles kommt aus der Datenbank – ein Abruf
löst keine Abfrage bei Hosts, Proxmox oder Agents aus. Je Host und Container gibt es eigene Reihen
(``syschecker_host_*``, ``syschecker_container_*``, Labels ``host`` und ``id``); mit ``?hosts=0`` nur die Summen.
"""

from __future__ import annotations

import json
import os
import time

from . import __version__, signing
from .db import Database

CONTENT_TYPE = "text/plain; version=0.0.4; charset=utf-8"


def _esc(v) -> str:
    return str(v).replace("\\", "\\\\").replace("\n", "\\n").replace('"', '\\"')


class Out:
    def __init__(self):
        self.lines: list[str] = []
        self._seen: set[str] = set()

    def metric(self, name: str, help_: str, value, labels: dict | None = None, kind: str = "gauge") -> None:
        if name not in self._seen:
            self._seen.add(name)
            self.lines.append(f"# HELP {name} {help_}")
            self.lines.append(f"# TYPE {name} {kind}")
        lab = ",".join(f'{k}="{_esc(v)}"' for k, v in (labels or {}).items())
        val = "NaN" if value is None else (int(value) if isinstance(value, bool) else value)
        self.lines.append(f"{name}{{{lab}}} {val}" if lab else f"{name} {val}")

    def text(self) -> str:
        return "\n".join(self.lines) + "\n"


def os_family(h: dict) -> str:
    return {"windows": "windows", "macos": "macos"}.get(h.get("os_id") or "", "linux")


def collect(db: Database, settings, per_host: bool = True, at: float | None = None) -> str:
    from .api import host_status
    at = at or time.time()
    o = Out()
    o.metric("syschecker_info", "Version des syschecker-Servers", 1, {"version": __version__})
    o.metric("syschecker_scrape_timestamp_seconds", "Zeitpunkt dieser Auswertung", int(at))
    hosts = db.query("SELECT id, hostname, os_id, os_pretty, kernel, profile, role, agent_version, facts_json, "
                     "last_report, last_seen, "
                     "reboot_required, update_count, security_count, vuln_count, exposed_ports, baseline_score, "
                     "health_crit, health_warn, outdated_apps, maintenance_until, fw_type, fw_active, ping_ms, ping_ok_at, "
                     "ping_checked_at, primary_ip FROM hosts")
    lin, win, mac = signing.agent_release(settings), signing.windows_release(settings), signing.macos_release(settings)
    groups: dict[tuple, int] = {}
    agg: dict[str, dict[str, int]] = {}
    scores: dict[str, list[int]] = {}
    outdated: dict[str, int] = {}
    from .baseline import excepted_hosts
    fw_ok = excepted_hosts(db, "firewall")
    for h in hosts:
        role = h.get("role") or "server"
        h["status"] = host_status(h, settings.offline_after)
        key = (role, os_family(h), h["status"])
        groups[key] = groups.get(key, 0) + 1
        a = agg.setdefault(role, {"security": 0, "updates": 0, "reboot": 0, "vulns": 0, "exposed": 0,
                                  "maintenance": 0, "firewall_off": 0, "outdated_apps": 0})
        a["security"] += 1 if h["security_count"] else 0
        a["updates"] += 1 if h["update_count"] else 0
        a["reboot"] += 1 if h["reboot_required"] else 0
        a["vulns"] += 1 if h["vuln_count"] else 0
        a["exposed"] += 1 if h["exposed_ports"] else 0
        a["maintenance"] += 1 if (h["maintenance_until"] or 0) > at else 0
        a["firewall_off"] += 1 if h["fw_type"] is not None and not h["fw_active"] and h["id"] not in fw_ok else 0
        a["outdated_apps"] += 1 if h["outdated_apps"] else 0
        if h["baseline_score"] is not None:
            scores.setdefault(role, []).append(h["baseline_score"])
        rel = {"windows": win, "macos": mac}.get(h.get("os_id") or "", lin)
        try:
            facts = json.loads(h.get("facts_json") or "{}")
        except ValueError:
            facts = {}
        if signing.update_state({**h, "facts": facts}, rel) in ("outdated", "reinstall"):
            outdated[os_family(h)] = outdated.get(os_family(h), 0) + 1
    for (role, fam, status), n in sorted(groups.items()):
        o.metric("syschecker_hosts", "Hosts nach Rolle, Betriebssystem und Status (online, offline, away = Client "
                 "nicht verbunden, new = noch kein Bericht)", n, {"role": role, "os": fam, "status": status})
    labels = {"security": ("syschecker_hosts_security_updates", "Hosts mit ausstehenden Sicherheitsupdates"),
              "updates": ("syschecker_hosts_updates", "Hosts mit ausstehenden Updates"),
              "reboot": ("syschecker_hosts_reboot_required", "Hosts, die einen Neustart brauchen"),
              "vulns": ("syschecker_hosts_vulnerable", "Hosts mit bekannten Sicherheitslücken"),
              "exposed": ("syschecker_hosts_exposed_ports", "Hosts mit von außen erreichbaren Ports"),
              "maintenance": ("syschecker_hosts_maintenance", "Hosts im Wartungsmodus"),
              "firewall_off": ("syschecker_hosts_firewall_inactive", "Hosts mit inaktiver Firewall"),
              "outdated_apps": ("syschecker_hosts_outdated_apps", "Hosts mit veralteten Programmen (winget/Homebrew)")}
    for k, (name, help_) in labels.items():
        for role in sorted(agg) or ["server"]:
            o.metric(name, help_, agg.get(role, {}).get(k, 0), {"role": role})
    for role in sorted(scores):
        vals = scores[role]
        o.metric("syschecker_baseline_score_avg", "Grundschutz: durchschnittliche Punktzahl (0–100)",
                 round(sum(vals) / len(vals), 1), {"role": role})
        o.metric("syschecker_baseline_score_min", "Grundschutz: schlechteste Punktzahl (0–100)", min(vals),
                 {"role": role})
    for fam in ("linux", "windows", "macos"):
        o.metric("syschecker_agents_outdated", "Hosts mit veraltetem Agent", outdated.get(fam, 0), {"os": fam})
    for sev in ("critical", "warning"):
        n = db.one("SELECT COUNT(*) AS n FROM host_health WHERE severity = ?", (sev,))["n"]
        o.metric("syschecker_health_issues", "Aktive Betriebsprobleme (Speicher, Dienste, Zertifikate, Last)", n,
                 {"severity": sev})
    jobs = {r["status"]: r["n"] for r in db.query("SELECT status, COUNT(*) AS n FROM jobs GROUP BY status")}
    for st in ("draft", "pending", "running", "success", "failed", "cancelled", "retry"):
        o.metric("syschecker_jobs", "Jobs nach Status", jobs.get(st, 0), {"status": st})
    day = int(at) - 86400
    o.metric("syschecker_jobs_failed_24h", "In den letzten 24 Stunden fehlgeschlagene Jobs",
             db.one("SELECT COUNT(*) AS n FROM jobs WHERE status = 'failed' AND resolved_by IS NULL "
                    "AND finished_at >= ?", (day,))["n"])
    notes = {r["status"]: r["n"] for r in db.query("SELECT status, COUNT(*) AS n FROM notifications GROUP BY status")}
    for st in ("pending", "failed"):
        o.metric("syschecker_notifications", "Benachrichtigungen, die noch nicht oder nicht zugestellt wurden",
                 notes.get(st, 0), {"status": st})
    o.metric("syschecker_pending_approvals", "Registrierungen, die auf Freigabe warten",
             db.one("SELECT COUNT(*) AS n FROM pending_hosts")["n"])
    o.metric("syschecker_discovered_unmanaged", "Gefundene Geräte ohne Agent (Status neu)",
             db.one("SELECT COUNT(*) AS n FROM discovered_devices WHERE host_id IS NULL AND status = 'new'")["n"])
    from . import clients
    o.metric("syschecker_clients_orphaned", "Clients, die sich länger als eingestellt nicht gemeldet haben",
             len(clients.orphans(db, at)))
    for r in db.query("SELECT p.cluster_id, c.name, p.issues_json, p.error, p.checked_at FROM pve_health p "
                      "LEFT JOIN proxmox_clusters c ON c.id = p.cluster_id ORDER BY p.cluster_id"):
        lab = {"cluster": r["name"] or str(r["cluster_id"])}
        try:
            issues = json.loads(r["issues_json"] or "[]")
        except ValueError:
            issues = []
        o.metric("syschecker_proxmox_up", "Proxmox-Umgebung beim letzten Abruf erreichbar", 0 if r["error"] else 1, lab)
        for sev in ("critical", "warning"):
            o.metric("syschecker_proxmox_issues", "Probleme der Proxmox-Umgebung (Nodes, Storage, ZFS, Ceph …)",
                     sum(1 for i in issues if isinstance(i, dict) and i.get("severity") == sev), {**lab, "severity": sev})
        o.metric("syschecker_proxmox_checked_timestamp_seconds", "Letzter Abruf der Proxmox-Umgebung",
                 r["checked_at"], lab)
    bk = {r["severity"]: r["n"] for r in db.query("SELECT severity, COUNT(*) AS n FROM vm_backup_alerts GROUP BY 1")}
    for sev in ("critical", "warning"):
        o.metric("syschecker_vm_backup_alerts", "VMs ohne aktuelles Backup", bk.get(sev, 0), {"severity": sev})
    o.metric("syschecker_restore_tests_failed", "VMs, deren letzter Wiederherstellungstest fehlschlug",
             db.one("SELECT COUNT(*) AS n FROM vm_restore_tests t WHERE ok = 0 AND ts = (SELECT MAX(ts) FROM "
                    "vm_restore_tests x WHERE x.cluster_id = t.cluster_id AND x.vmid = t.vmid)")["n"])
    from . import seclog
    sc = seclog.counts(db, int(at) - 86400)
    for kind, (label, _) in seclog.KINDS.items():
        o.metric("syschecker_seclog_events_24h", "Einträge in den Sicherheitsprotokollen der Hosts (24 h) je Art",
                 sc.get(kind, 0), {"kind": kind})
    o.metric("syschecker_log_forward_backlog", "Noch nicht weitergeleitete Audit-/Ereigniseinträge (Syslog, Splunk …)",
             db.one("SELECT COUNT(*) AS n FROM log_outbox")["n"])
    last = int(db.get_setting("backup_last") or 0)
    o.metric("syschecker_backup_last_timestamp_seconds", "Letzte erfolgreiche Sicherung der Server-Datenbank "
             "(0 = noch keine)", last)
    try:
        size = (db.one("SELECT pg_database_size(current_database()) AS n")["n"] if db.pg
                else os.path.getsize(settings.db_path))
    except Exception:  # noqa: BLE001 – Größe ist nur eine Zusatzinfo
        size = None
    o.metric("syschecker_db_size_bytes", "Größe der Datenbank", size)
    if db.pg:
        from . import standby
        for n in standby.status(db)["nodes"]:
            o.metric("syschecker_server_node_up", "syschecker-Server mit Lebenszeichen (Standby-Betrieb, 1/0)",
                     n["online"], {"node": n["node"], "role": n["role"]})
            o.metric("syschecker_server_node_active", "Führt die Hintergrund-Dienste aus (genau einer sollte 1 sein)",
                     n["active"], {"node": n["node"], "role": n["role"]})
    if per_host:
        _per_host(o, db, hosts)
    return o.text()


def _per_host(o: Out, db: Database, hosts: list[dict]) -> None:
    hosts = sorted(hosts, key=lambda x: x["hostname"].lower())

    def lab(h: dict) -> dict:
        return {"host": h["hostname"], "id": h["id"]}
    for h in hosts:
        o.metric("syschecker_host_info", "Host-Informationen", 1,
                 {**lab(h), "os": h["os_pretty"] or "", "kernel": h["kernel"] or "", "profile": h["profile"] or "",
                  "role": h.get("role") or "server", "os_family": os_family(h), "agent": h["agent_version"] or ""})
    for h in hosts:
        o.metric("syschecker_host_up", "1 = online (Clients: verbunden), 0 = offline/nicht verbunden/neu",
                 1 if h["status"] == "online" else 0, lab(h))
    for name, help_, col in (
            ("syschecker_host_updates", "Ausstehende Paketupdates", "update_count"),
            ("syschecker_host_security_updates", "Ausstehende Sicherheitsupdates", "security_count"),
            ("syschecker_host_reboot_required", "Neustart erforderlich (1/0)", "reboot_required"),
            ("syschecker_host_last_seen_seconds", "Unix-Zeit der letzten Meldung", "last_seen"),
            ("syschecker_host_vulnerabilities", "Bekannte Sicherheitslücken", "vuln_count"),
            ("syschecker_host_exposed_ports", "Von außen erreichbare Ports", "exposed_ports"),
            ("syschecker_host_baseline_score", "Grundschutz-Punktzahl (0–100)", "baseline_score"),
            ("syschecker_host_health_critical", "Kritische Betriebsprobleme", "health_crit"),
            ("syschecker_host_health_warning", "Betriebsprobleme (Warnung)", "health_warn")):
        for h in hosts:
            if h[col] is None and col != "last_seen":
                continue
            o.metric(name, help_, h[col] or 0, lab(h))
    for h in hosts:
        if h.get("ping_checked_at"):
            ok = h["ping_ok_at"] and h["ping_ok_at"] >= h["ping_checked_at"]
            o.metric("syschecker_host_ping_seconds", "Antwortzeit beim letzten Ping (NaN = keine Antwort)",
                     round(h["ping_ms"] / 1000, 4) if ok and h["ping_ms"] is not None else None, lab(h))
    for c in db.query("SELECT c.*, h.hostname FROM containers c JOIN hosts h ON h.id = c.host_id "
                      "ORDER BY h.hostname, c.name"):
        cl = {"host": c["hostname"], "container": c["name"], "image": c["image"] or ""}
        o.metric("syschecker_container_running", "Container läuft (1/0)", 1 if c["state"] == "running" else 0, cl)
        o.metric("syschecker_container_problem", "Container hat ein Problem (1/0)", 1 if c["problem"] else 0, cl)
        o.metric("syschecker_container_update_available", "Neueres Image verfügbar (1/0)",
                 1 if c["update_available"] or c["recreate_needed"] else 0, cl)
