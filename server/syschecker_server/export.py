"""Exporte (CSV) und Patch-Bericht (PDF/CSV, auch monatlich per E-Mail).

CSV: Semikolon, UTF-8 mit BOM – öffnet sich in Excel/LibreOffice direkt mit Umlauten. Zellen, die mit = + - @
beginnen, bekommen ein ' vorangestellt (keine Formeln aus Agent-Daten in der Tabellenkalkulation).
"""

from __future__ import annotations

import csv
import io
import json
import time
from datetime import datetime

from . import eol, groups, i18n
from .db import UPDATE_JOB_TYPES, Database
from .plural import count as pl_count

KINDS = {
    "hosts": "Hosts (Übersicht)",
    "updates": "Offene Updates je Host",
    "packages": "Installierte Pakete je Host",
    "vulns": "Sicherheitslücken je Host",
    "health": "Zustandsprobleme",
    "services": "Dienste je Host",
    "accounts": "Benutzerkonten je Host",
    "network": "IP-Adressen und Netzwerkkarten je Host",
    "containers": "Container je Host",
}


def _safe(v):
    if isinstance(v, str) and v[:1] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + v
    return v


def to_csv(header: list[str], rows) -> bytes:
    """CSV in der Sprache der Anfrage: Überschriften und feste Texte (ja, offen …) übersetzt, Daten unverändert."""
    buf = io.StringIO()
    w = csv.writer(buf, delimiter=";", lineterminator="\r\n")
    w.writerow([i18n.t(h) for h in header])
    for r in rows:
        w.writerow([_safe(i18n.t(v) if isinstance(v, str) else v) for v in r])
    return ("﻿" + buf.getvalue()).encode("utf-8")


def _dt(ts, tz=None) -> str:
    if tz is None:
        from .usertz import current
        tz = current()
    return datetime.fromtimestamp(ts, tz).strftime("%Y-%m-%d %H:%M") if ts else ""


def _hosts(db: Database, group: str | None, role: str = "") -> list[dict]:
    hosts = db.list_hosts()
    if role:
        if role not in ("server", "client"):
            raise ValueError("Rolle: server, client oder leer")
        hosts = [h for h in hosts if (h.get("role") or "server") == role]
    if group:
        g = groups.get_group(db, group)
        if not g:
            raise ValueError(f"Unbekannte Gruppe: {group}")
        ids = groups.member_ids(db, [g["name"]])
        hosts = [h for h in hosts if h["id"] in ids]
    return hosts


def dataset(db: Database, kind: str, group: str | None = None, tz=None, host_ids=None,
            q: str = "", role: str = "") -> tuple[list[str], list[list]]:
    """Export-Tabelle. host_ids: nur diese Hosts (z. B. Host-Seite); q: nur Zeilen, die den Text enthalten
    (wie das Filterfeld der Übersicht); role: nur Server bzw. nur Clients."""
    header, rows = _dataset(db, kind, group, tz, host_ids, role)
    if q:
        needle = q.lower()
        rows = [r for r in rows if needle in " ".join(str(v) for v in r).lower()]
    return header, rows


def _dataset(db: Database, kind: str, group: str | None, tz, host_ids, role: str = "") -> tuple[list[str], list[list]]:
    hosts = _hosts(db, group, role)
    if host_ids is not None:
        wanted = set(host_ids)
        hosts = [h for h in hosts if h["id"] in wanted]
    names = {h["id"]: h["hostname"] for h in hosts}
    ids = list(names)
    marks = ",".join("?" * len(ids)) or "''"
    if kind == "hosts":
        header = ["Host", "FQDN", "IP", "Betriebssystem", "Kernel", "Profil", "Tags", "Agent", "Pakete", "Updates",
                  "Sicherheitsupdates", "Neustart nötig", "Sicherheitslücken", "Zustand kritisch", "Zustand Warnung",
                  "Support-Ende", "Updates gesperrt", "Grundschutz (Punkte)", "Team", "Ansprechpartner", "Standort",
                  "Zuletzt gesehen", "Rolle"]
        rows = []
        from .teams import contact_of, team_map
        tmap = team_map(db)
        for h in hosts:
            found = eol.eol_for(db, h["os_id"], h["os_version"], h.get("os_pretty") or "") if h.get("os_id") else None
            rows.append([h["hostname"], h["fqdn"] or "", h["primary_ip"] or "", h["os_pretty"] or "", h["kernel"] or "",
                         h["profile"] or "", h["tags"] or "", h["agent_version"] or "", h["package_count"],
                         h["update_count"], h["security_count"], "ja" if h["reboot_required"] else "nein",
                         h["vuln_count"] or 0, h["health_crit"] or 0, h["health_warn"] or 0,
                         found[0] if found else "", "ja" if h["update_lock"] else "nein",
                         "" if h.get("baseline_score") is None else h["baseline_score"],
                         (tmap.get(h["id"]) or {}).get("name", ""), contact_of(h.get("contact"), tmap.get(h["id"]))[0],
                         h.get("location") or "",
                         _dt(h["last_seen"], tz), "Client" if h.get("role") == "client" else "Server"])
        return header, rows
    if kind == "updates":
        header = ["Host", "Paket", "Architektur", "Installiert", "Neu", "Quelle", "Sicherheit", "Offen seit"]
        rows = [[names[r["host_id"]], r["name"], r["arch"], r["current_version"] or "", r["new_version"],
                 r["source"] or "", "ja" if r["security"] else "nein", _dt(r["first_seen"], tz)[:10]]
                for r in db.query_ro(f"SELECT * FROM updates WHERE host_id IN ({marks}) ORDER BY host_id, name", ids)]
        rows.sort(key=lambda r: (r[0].lower(), r[1]))
        return header, rows
    if kind == "packages":
        header = ["Host", "Paket", "Architektur", "Version"]
        rows = [[names[r["host_id"]], r["name"], r["arch"], r["version"]]
                for r in db.query_ro(f"SELECT * FROM packages WHERE host_id IN ({marks}) ORDER BY name", ids)]
        rows.sort(key=lambda r: (r[0].lower(), r[1]))
        return header, rows
    if kind == "vulns":
        header = ["Host", "Meldung", "CVEs", "Schweregrad", "Paket", "Installiert", "Behoben in", "Bekannt seit",
                  "Beschreibung"]
        rows = [[names[r["host_id"]], r["advisory_id"], r["cves"] or "", r["severity"] or "", r["package"],
                 r["installed"], r["fixed"], _dt(r["first_seen"], tz)[:10], r["summary"] or ""]
                for r in db.query_ro(
                    "SELECT h.*, a.cves, a.severity, a.summary FROM vuln_hits h "
                    f"LEFT JOIN vuln_advisories a ON a.id = h.advisory_id WHERE h.host_id IN ({marks})", ids)]
        rows.sort(key=lambda r: (r[0].lower(), r[1]))
        return header, rows
    if kind == "health":
        header = ["Host", "Art", "Schwere", "Meldung", "Seit"]
        rows = [[names[r["host_id"]], r["kind"], "kritisch" if r["severity"] == "critical" else "Warnung",
                 r["message"], _dt(r["since"], tz)]
                for r in db.query(f"SELECT * FROM host_health WHERE host_id IN ({marks}) AND NOT EXISTS ("
                                  "SELECT 1 FROM health_ignores i WHERE i.host_id = host_health.host_id "
                                  "AND i.key = host_health.key)", ids)]
        rows.sort(key=lambda r: (r[2] != "kritisch", r[0].lower()))
        return header, rows
    if kind == "services":
        header = ["Host", "Dienst", "Start", "Status", "Zustand", "Beschreibung"]
        rows = [[names[r["host_id"]], r["name"], r["enabled"] or "", r["active"] or "", r["sub"] or "",
                 r["description"] or ""]
                for r in db.query_ro(f"SELECT * FROM services WHERE host_id IN ({marks})", ids)]
        rows.sort(key=lambda r: (r[0].lower(), r[1].lower()))
        return header, rows
    if kind == "accounts":
        header = ["Host", "Konto", "UID", "Gruppen", "Admin", "Anmeldung möglich", "Systemkonto", "Passwort",
                  "SSH-Schlüssel"]
        rows = [[names[r["host_id"]], r["name"], "" if r["uid"] is None else r["uid"], r["groups"] or "",
                 "ja" if r["admin"] else "nein", "ja" if r["login"] else "nein", "ja" if r["system"] else "nein",
                 r["password"] or "", r["key_count"] or 0]
                for r in db.query_ro(f"SELECT * FROM host_users WHERE host_id IN ({marks})", ids)]
        rows.sort(key=lambda r: (r[0].lower(), r[1].lower()))
        return header, rows
    if kind == "network":
        header = ["Host", "Schnittstelle", "Familie", "Adresse", "Präfix", "Netz", "MAC", "Bereich", "DHCP", "virtuell"]
        rows = [[names[r["host_id"]], r["iface"], r["family"], r["address"], "" if r["prefix"] is None else r["prefix"],
                 r["network"] or "", r["mac"] or "", r["scope"] or "", "ja" if r["dynamic"] else "nein",
                 "ja" if r["virtual"] else "nein"]
                for r in db.query_ro(f"SELECT * FROM ip_addresses WHERE host_id IN ({marks})", ids)]
        rows.sort(key=lambda r: (r[0].lower(), r[1], r[3]))
        return header, rows
    if kind == "containers":
        header = ["Host", "Container", "Image", "Status", "Compose-Projekt", "Problem", "Update verfügbar"]
        rows = [[names[r["host_id"]], r["name"], r["image"] or "", r["state"] or "", r["compose_project"] or "",
                 r["problem"] or "", "ja" if r["update_available"] else "nein"]
                for r in db.query_ro(f"SELECT * FROM containers WHERE host_id IN ({marks})", ids)]
        rows.sort(key=lambda r: (r[0].lower(), r[1]))
        return header, rows
    raise ValueError("Unbekannter Export")


def host_detail(db: Database, host_id: str, admin: bool = False) -> dict:
    """Alles zu einem Host als ein JSON-Dokument (Host-Seite → Export). Geheimnisse nur für Admins."""
    host = db.get_host(host_id)
    if not host:
        raise ValueError("Host nicht gefunden")
    q = lambda sql: db.query_ro(sql, (host_id,))  # noqa: E731
    plan = db.plan_for_host(host_id)
    from .vms import vm_for_host
    vm = vm_for_host(db, host_id)
    out = {
        "exported_at": int(datetime.now().timestamp()),
        "host": {k: v for k, v in host.items() if k not in ("token_hash", "facts_json")},
        "packages": q("SELECT name, arch, version, manual, added, source FROM packages WHERE host_id = ? ORDER BY name"),
        "updates": q("SELECT name, arch, current_version, new_version, source, security, first_seen FROM updates "
                     "WHERE host_id = ? ORDER BY security DESC, name"),
        "services": q("SELECT name, enabled, active, sub, description FROM services WHERE host_id = ? ORDER BY name"),
        "accounts": q("SELECT name, uid, gid, home, shell, groups, system, login, admin, password, key_count "
                      "FROM host_users WHERE host_id = ? ORDER BY name"),
        "ip_addresses": q("SELECT iface, family, address, prefix, network, mac, scope, dynamic, virtual "
                          "FROM ip_addresses WHERE host_id = ? ORDER BY iface, family"),
        "containers": q("SELECT * FROM containers WHERE host_id = ? ORDER BY name"),
        "cron": q("SELECT * FROM host_cron WHERE host_id = ? ORDER BY source, line"),
        "vulnerabilities": q("SELECT advisory_id, package, installed, fixed, first_seen FROM vuln_hits "
                             "WHERE host_id = ? ORDER BY advisory_id"),
        "health": q("SELECT kind, severity, message, since FROM host_health WHERE host_id = ?"),
        "jobs": q("SELECT id, type, status, created_at, created_by, finished_at, exit_code FROM jobs "
                  "WHERE host_id = ? ORDER BY id DESC LIMIT 100"),
        "plan": plan["plan"] if plan else None,
        "proxmox_vm": {k: vm.get(k) for k in ("cluster_id", "vmid", "name", "node", "status", "ostype")} if vm else None,
    }
    if not admin:
        from .api import redact
        out = redact(out)
    return out


def _pve_problems(db: Database) -> int:
    from .pvemon import problem_count
    return problem_count(db)


def summary(db: Database, offline_after: int) -> dict:
    """Kennzahlen wie auf Übersicht und Dashboard."""
    import time as _time

    from .api import host_status
    hosts = db.query("SELECT id, os_id, kernel, profile, last_seen, last_report, ping_ok_at, ping_checked_at, "
                     "update_count, security_count, reboot_required, fw_type, fw_active, role, maintenance_until, "
                     "container_problems, container_updates FROM hosts")
    from .baseline import excepted_hosts
    fw_ok = excepted_hosts(db, "firewall")
    status: dict = {}
    for h in hosts:
        st = host_status(h, offline_after)
        status[st] = status.get(st, 0) + 1
    one = lambda sql: db.one(sql)["n"]  # noqa: E731
    return {
        "hosts": len(hosts), "online": status.get("online", 0), "offline": status.get("offline", 0),
        "new": status.get("new", 0), "windows_hosts": sum(1 for h in hosts if h["os_id"] == "windows"),
        "clients": sum(1 for h in hosts if h["role"] == "client"), "clients_away": status.get("away", 0),
        "security_hosts": sum(1 for h in hosts if h["security_count"]),
        "update_hosts": sum(1 for h in hosts if h["update_count"]),
        "reboot_required": sum(1 for h in hosts if h["reboot_required"]),
        "firewall_inactive": sum(1 for h in hosts if h["fw_type"] is not None and not h["fw_active"]
                                 and h["id"] not in fw_ok),
        "kernels": len({h["kernel"] for h in hosts if h["kernel"]}),
        "packages": one("SELECT COUNT(DISTINCT name) AS n FROM packages"),
        "containers": one("SELECT COUNT(*) AS n FROM containers"),
        "below_min_version": one("SELECT COUNT(DISTINCT host_id) AS n FROM min_version_hits"),
        "vulnerable_hosts": one("SELECT COUNT(DISTINCT host_id) AS n FROM vuln_hits"),
        "health_hosts": one("SELECT COUNT(DISTINCT host_id) AS n FROM host_health"),
        "proxmox_vms": one("SELECT COUNT(*) AS n FROM proxmox_vms WHERE template = 0"),
        "proxmox_problems": _pve_problems(db),
        "jobs_pending": one("SELECT COUNT(*) AS n FROM jobs WHERE status IN ('pending', 'running')"),
        "jobs_failed_24h": one(f"SELECT COUNT(*) AS n FROM jobs WHERE status = 'failed' AND resolved_by IS NULL "
                               f"AND finished_at > "
                               f"{int(_time.time()) - 86400}"),
        # weitere Kacheln der Übersicht
        "patch_overdue": one("SELECT COUNT(DISTINCT host_id) AS n FROM host_health WHERE kind = 'patch'"),
        "eol_soon": one("SELECT COUNT(DISTINCT host_id) AS n FROM host_health WHERE kind = 'eol'"),
        "vm_backup_missing": one("SELECT COUNT(*) AS n FROM vm_backup_alerts"),
        "drift_hosts": _drift_hosts(db, offline_after),
        "maintenance": sum(1 for h in hosts if (h["maintenance_until"] or 0) > _time.time()),
        "container_problems": sum(h["container_problems"] or 0 for h in hosts),
        "container_updates": sum(h["container_updates"] or 0 for h in hosts),
    }


def _drift_hosts(db: Database, offline_after: int) -> int:
    """Hosts, die vom Profil abweichen (wie die Kachel „weichen vom Profil ab“)."""
    import time as _time

    from . import drift
    now_ts = int(_time.time())
    return sum(1 for h in db.list_hosts()
               if drift.drift_count(drift.host_issues(db, h, offline_after, now_ts)))


SUMMARY_LABELS = {
    "hosts": "Hosts", "online": "online", "offline": "offline", "new": "neu (noch kein Report)",
    "windows_hosts": "Windows-Hosts", "clients": "davon Clients",
    "clients_away": "Clients nicht verbunden", "security_hosts": "Hosts mit Sicherheitsupdates",
    "update_hosts": "Hosts mit Updates", "reboot_required": "Neustart nötig", "firewall_inactive": "Firewall aus",
    "kernels": "verschiedene Kernel", "packages": "verschiedene Pakete", "containers": "Container",
    "below_min_version": "Hosts unter Mindestversion", "vulnerable_hosts": "Hosts mit Sicherheitslücken",
    "health_hosts": "Hosts mit Zustandsproblemen", "proxmox_vms": "Proxmox-VMs",
    "proxmox_problems": "Proxmox-Probleme (Nodes, Storage)", "jobs_pending": "Jobs offen",
    "jobs_failed_24h": "Jobs fehlgeschlagen (24 h)", "patch_overdue": "Sicherheitsupdates zu lange offen",
    "eol_soon": "Betriebssystem bald ohne Updates", "vm_backup_missing": "VMs ohne aktuelles Backup",
    "drift_hosts": "weichen vom Profil ab", "maintenance": "im Wartungsmodus",
    "container_problems": "Container-Probleme", "container_updates": "Container-Updates",
}


# --------------------------------------------------------------------------
# Patch-Bericht
# --------------------------------------------------------------------------

MONTHS = ["Januar", "Februar", "März", "April", "Mai", "Juni", "Juli", "August", "September", "Oktober",
          "November", "Dezember"]


def month_bounds(month: str, tz) -> tuple[float, float, str]:
    """'2026-09' -> (Beginn, Ende, 'September 2026') in der eingestellten Zeitzone."""
    try:
        y, m = (int(p) for p in month.split("-"))
        start = datetime(y, m, 1, tzinfo=tz)
    except (ValueError, TypeError):
        raise ValueError("Monat im Format JJJJ-MM angeben") from None
    end = datetime(y + (m == 12), m % 12 + 1, 1, tzinfo=tz)
    return start.timestamp(), end.timestamp(), f"{i18n.t(MONTHS[m - 1])} {y}"


def previous_month(at: float, tz) -> str:
    d = datetime.fromtimestamp(at, tz)
    y, m = (d.year, d.month - 1) if d.month > 1 else (d.year - 1, 12)
    return f"{y}-{m:02d}"


ROLE_LABEL = {"server": "Server", "client": "Clients"}


def patch_report(db: Database, month: str, tz, hosts: list[dict] | None = None, group: str | None = None,
                 at: float | None = None, role: str = "") -> dict:
    """role: '' (Server und Clients, im Bericht getrennt ausgewiesen), server oder client."""
    from . import health
    if role not in ("", "server", "client"):
        raise ValueError("Rolle: server, client oder leer")
    at = at or time.time()
    start, end, label = month_bounds(month, tz)
    hosts = hosts if hosts is not None else _hosts(db, group)
    if role:
        hosts = [h for h in hosts if (h.get("role") or "server") == role]
    patch_days = health.config(db).get("patch_days") or 7
    ids = [h["id"] for h in hosts]
    marks = ",".join("?" * len(ids)) or "''"
    applied = {r["host_id"]: r for r in db.query(
        f"SELECT host_id, COUNT(*) AS n, MAX(ts) AS last FROM package_events WHERE host_id IN ({marks}) "
        "AND action IN ('upgraded', 'installed') AND ts >= ? AND ts < ? GROUP BY host_id", (*ids, start, end))}
    last_patch = {r["host_id"]: r["last"] for r in db.query(
        f"SELECT host_id, MAX(ts) AS last FROM package_events WHERE host_id IN ({marks}) AND action = 'upgraded' "
        "AND ts < ? GROUP BY host_id", (*ids, end))}
    oldest = {r["host_id"]: r["oldest"] for r in db.query(
        f"SELECT host_id, MIN(first_seen) AS oldest FROM updates WHERE host_id IN ({marks}) AND security = 1 "
        "GROUP BY host_id", ids)}
    jt = ",".join("?" * len(UPDATE_JOB_TYPES))
    jobs = {r["host_id"]: r for r in db.query(
        f"SELECT host_id, SUM(status = 'success') AS ok, SUM(status = 'failed') AS failed FROM jobs "
        f"WHERE host_id IN ({marks}) AND type IN ({jt}) AND finished_at >= ? AND finished_at < ? GROUP BY host_id",
        (*ids, *UPDATE_JOB_TYPES, start, end))}
    rows = []
    for h in sorted(hosts, key=lambda x: ((x.get("role") or "server") != "server", x["hostname"].lower())):
        age = int((at - oldest[h["id"]]) // 86400) if oldest.get(h["id"]) else None
        if not h.get("last_report"):
            status = "kein Bericht"
        elif not h["security_count"]:
            status = "aktuell"
        elif age is not None and age >= patch_days:
            status = "überfällig"
        else:
            status = "offen"
        found = eol.eol_for(db, h["os_id"], h["os_version"], h.get("os_pretty") or "") if h.get("os_id") else None
        eol_left = eol.days_left(found[0]) if found else None
        j = jobs.get(h["id"]) or {}
        rows.append({
            "host_id": h["id"], "hostname": h["hostname"], "os": h["os_pretty"] or "", "status": status,
            "role": h.get("role") or "server",
            "applied": (applied.get(h["id"]) or {}).get("n") or 0, "last_patch": last_patch.get(h["id"]),
            "updates": h["update_count"], "security": h["security_count"], "oldest_days": age,
            "reboot": bool(h["reboot_required"]), "vulns": h.get("vuln_count") or 0,
            "jobs_ok": j.get("ok") or 0, "jobs_failed": j.get("failed") or 0,
            "eol": found[0] if found else "", "eol_left": eol_left, "locked": bool(h.get("update_lock")),
            "baseline": h.get("baseline_score"),
        })
    summary = _patch_summary(rows)
    by_role = {r: _patch_summary([x for x in rows if x["role"] == r]) for r in ROLE_LABEL
               if any(x["role"] == r for x in rows)}
    return {"month": month, "label": label, "group": group or "", "role": role, "rows": rows, "summary": summary,
            "by_role": by_role if len(by_role) > 1 else {}, "patch_days": patch_days,
            "created": datetime.fromtimestamp(at, tz).strftime(
                "%Y-%m-%d %H:%M" if i18n.current() == "en" else "%d.%m.%Y %H:%M"), "partial": end > at}


def _patch_summary(rows: list[dict]) -> dict:
    n = len(rows)
    current = sum(1 for r in rows if r["status"] == "aktuell")
    overdue = sum(1 for r in rows if r["status"] == "überfällig")
    return {
        "hosts": n, "current": current, "overdue": overdue,
        "compliance": round(100 * (n - overdue) / n) if n else 100,
        "applied": sum(r["applied"] for r in rows), "patched_hosts": sum(1 for r in rows if r["applied"]),
        "security_open": sum(r["security"] for r in rows), "reboot": sum(1 for r in rows if r["reboot"]),
        "jobs_ok": sum(r["jobs_ok"] for r in rows), "jobs_failed": sum(r["jobs_failed"] for r in rows),
        "vuln_hosts": sum(1 for r in rows if r["vulns"]),
        "eol_hosts": sum(1 for r in rows if r["eol_left"] is not None and r["eol_left"] < 180),
        "no_report": sum(1 for r in rows if r["status"] == "kein Bericht"),
        "baseline_avg": round(sum(r["baseline"] for r in rows if r["baseline"] is not None) /
                              max(1, sum(1 for r in rows if r["baseline"] is not None)))
        if any(r["baseline"] is not None for r in rows) else None,
    }


def patch_title(rep: dict) -> str:
    parts = [i18n.t(f"Patch-Bericht {rep['label']}")]                      # je Teil übersetzbar
    if rep["group"]:
        parts.append(i18n.t(f"Gruppe {rep['group']}"))
    if rep.get("role"):
        parts.append(i18n.t(f"nur {ROLE_LABEL[rep['role']]}"))
    return " – ".join(parts)


def patch_csv(rep: dict, tz=None) -> bytes:
    header = ["Host", "Rolle", "Betriebssystem", "Status", f"Pakete aktualisiert ({rep['label']})", "Letzte Aktualisierung",
              "Offene Updates", "davon Sicherheit", "Älteste Sicherheitslücke offen (Tage)", "Neustart nötig",
              "Bekannte Lücken", "Update-Jobs ok", "Update-Jobs fehlgeschlagen", "Support-Ende", "Updates gesperrt",
              "Grundschutz (Punkte)"]
    return to_csv(header, [[r["hostname"], ROLE_LABEL[r["role"]].rstrip("s"), r["os"], r["status"], r["applied"], _dt(r["last_patch"], tz)[:10],
                            r["updates"], r["security"], "" if r["oldest_days"] is None else r["oldest_days"],
                            "ja" if r["reboot"] else "nein", r["vulns"], r["jobs_ok"], r["jobs_failed"], r["eol"],
                            "ja" if r["locked"] else "nein", "" if r["baseline"] is None else r["baseline"]]
                           for r in rep["rows"]])


STATUS_COLOR = {"aktuell": "ok", "offen": "warn", "überfällig": "crit", "kein Bericht": "muted"}


def patch_pdf(rep: dict, tz=None) -> bytes:
    from .pdf import PDF
    s = rep["summary"]
    title = patch_title(rep)
    doc = PDF(title=title, landscape=True, footer=f"syschecker · {title} · erstellt {rep['created']}")
    doc.heading(title, 18)
    running = i18n.t(" (Monat läuft noch)") if rep["partial"] else ""
    doc.paragraph(f"Erstellt am {rep['created']}. Aktualisierungen und Jobs beziehen sich auf {rep['label']}{running}; "
                  f"offene Updates, Neustarts, Lücken und Support-Ende zeigen den Stand bei Erstellung. „Überfällig“ = "
                  f"Sicherheitsupdate seit mindestens {rep['patch_days']} Tagen offen.", 8.5, (0.4, 0.4, 0.4))
    doc.tiles([
        (f"{s['compliance']} %", "ohne überfällige Sicherheitsupdates", "ok" if s["compliance"] >= 95 else "warn"
         if s["compliance"] >= 80 else "crit"),
        (str(s["hosts"]), "Hosts im Bericht", "text"),
        (str(s["current"]), "ohne offene Sicherheitsupdates", "ok"),
        (str(s["overdue"]), "mit überfälligen Sicherheitsupdates", "crit" if s["overdue"] else "ok"),
        (str(s["applied"]), f"Pakete aktualisiert auf {pl_count(s['patched_hosts'], 'Host|Hosts')}", "accent"),
        (f"{s['jobs_ok']} / {s['jobs_failed']}", "Update-Jobs erfolgreich / fehlgeschlagen",
         "crit" if s["jobs_failed"] else "text"),
        (str(s["security_open"]), "offene Sicherheitsupdates gesamt", "warn" if s["security_open"] else "ok"),
        (str(s["reboot"]), "Hosts warten auf Neustart", "warn" if s["reboot"] else "ok"),
        (str(s["vuln_hosts"]), "Hosts mit bekannten Lücken", "crit" if s["vuln_hosts"] else "ok"),
        (str(s["eol_hosts"]), "Betriebssystem bald/schon ohne Support", "warn" if s["eol_hosts"] else "ok"),
        (str(s["no_report"]), "Hosts ohne Bericht", "muted"),
        (f"{s['baseline_avg']}" if s["baseline_avg"] is not None else "–", "Grundschutz (Ø Punkte von 100)",
         "muted" if s["baseline_avg"] is None else "ok" if s["baseline_avg"] >= 90 else "warn"
         if s["baseline_avg"] >= 70 else "crit"),
    ])
    if rep.get("by_role"):
        roles = " · ".join(i18n.t(f"{ROLE_LABEL[k]}: {v['hosts']} Hosts, {v['compliance']} % ohne überfällige "
                                  f"Sicherheitsupdates, {v['overdue']} überfällig") for k, v in rep["by_role"].items())
        doc.paragraph(f"Getrennt nach Rolle: {roles}", 9)
    header = ["Host", "Betriebssystem", "Status", "aktualisiert", "zuletzt", "offen", "Sicherh.", "seit (T.)",
              "Neustart", "Lücken", "Jobs ok/Fehler", "Support-Ende", "Grundsch."]
    sections = [(k, [r for r in rep["rows"] if r["role"] == k]) for k in ROLE_LABEL]
    sections = [(k, rs) for k, rs in sections if rs] or [("server", [])]
    for role_key, section in sections:
        doc.heading(ROLE_LABEL[role_key] if len(sections) > 1 or rep.get("role") else "Hosts", 12)
        _patch_table(doc, header, section, tz)
    return doc.output()


def _patch_table(doc, header: list, section: list[dict], tz) -> None:
    rows, colors = [], []
    for r in section:
        eol_txt = ""
        if r["eol"]:
            eol_txt = datetime.strptime(r["eol"], "%Y-%m-%d").strftime("%m/%Y")
            if r["eol_left"] is not None and r["eol_left"] < 0:
                eol_txt += " (abgelaufen)"
        rows.append([r["hostname"] + (" (gesperrt)" if r["locked"] else ""), r["os"], r["status"], r["applied"],
                     _dt(r["last_patch"], tz)[:10], r["updates"], r["security"],
                     "" if r["oldest_days"] is None else r["oldest_days"], "ja" if r["reboot"] else "",
                     r["vulns"] or "", f"{r['jobs_ok']} / {r['jobs_failed']}", eol_txt,
                     "" if r["baseline"] is None else r["baseline"]])
        eol_c = "crit" if r["eol_left"] is not None and r["eol_left"] < 0 else \
            "warn" if r["eol_left"] is not None and r["eol_left"] < 180 else None
        colors.append([None, None, STATUS_COLOR[r["status"]], None, None, None, "crit" if r["security"] else None,
                       "crit" if r["status"] == "überfällig" else None, "warn" if r["reboot"] else None,
                       "crit" if r["vulns"] else None, "crit" if r["jobs_failed"] else None, eol_c,
                       None if r["baseline"] is None else "ok" if r["baseline"] >= 90 else "warn"
                       if r["baseline"] >= 70 else "crit"])
    doc.table(header, rows, [16, 15, 8, 7, 8, 5, 6, 6, 6, 5, 8, 12, 6], colors=colors,
              align=["l", "l", "l", "r", "l", "r", "r", "r", "l", "r", "r", "l", "r"])
    if not rows:
        doc.paragraph("Keine Hosts in dieser Auswahl.")


# --------------------------------------------------------------------------
# Monatlicher Versand (Zeitplan-Aktion „patch_report“)
# --------------------------------------------------------------------------

def send_monthly(db: Database, sched: dict, hosts: list[dict], notifier, at: float, force: bool = False) -> str:
    """Schickt den Bericht des Vormonats einmal pro Monat (Zeitplan z. B. Mo–Fr 07:00 -> erster Werktag).
    Fehlgeschlagene Kanäle werden beim nächsten Lauf erneut versucht."""
    from . import notify
    from .scheduling import timezone
    tz = timezone(db)
    month = previous_month(at, tz)
    key = f"patch_report_sent:{sched['id']}"
    state = json.loads(db.get_setting(key) or "{}")
    done = set(state.get("channels") or []) if state.get("month") == month and not force else set()
    if state.get("month") == month and state.get("complete") and not force:
        return f"Bericht {month} wurde bereits versendet"
    cfg = notify.load_config(db)
    channels = [c for c in ("email", "slack") if cfg[c]["enabled"]]
    if not channels or notifier is None:
        return "nicht versendet – E-Mail/Slack unter Verwaltung → Benachrichtigungen einrichten"
    group = sched.get("group_name") if sched.get("target") == "group" else ""
    url = (cfg.get("public_url") or "").rstrip("/")
    link = (f"{url}/reports/patch?month={month}" + (f"&group={group}" if group else "")
            + (f"&role={sched['role']}" if sched.get("role") else "")) if url else ""

    def compose():
        """Bericht, Betreff und Kurztext in der gerade gültigen Sprache (i18n.using)."""
        rep = patch_report(db, month, tz, hosts=hosts, group=group, at=at, role=sched.get("role") or "")
        s = rep["summary"]
        text = i18n.t(f"{s['hosts']} Hosts, {s['compliance']} % ohne überfällige Sicherheitsupdates, "
                      f"{s['overdue']} überfällig, {s['applied']} Pakete auf {s['patched_hosts']} Hosts aktualisiert, "
                      f"Update-Jobs {s['jobs_ok']} ok / {s['jobs_failed']} fehlgeschlagen, "
                      f"{s['reboot']} warten auf Neustart.")
        if rep["by_role"]:
            roles = "; ".join(i18n.t(f"{ROLE_LABEL[k]}: {v['hosts']} Hosts, {v['compliance']} %")
                              for k, v in rep["by_role"].items())
            text += " " + i18n.t(f"Davon {roles}.")
        return rep, "[syschecker] " + patch_title(rep), text

    errors = []
    label = month
    for ch in channels:
        if ch in done:
            continue
        try:
            if ch == "email":                                   # je Empfänger in seiner Sprache, PDF ebenso
                rcpts = notifier._recipients(cfg)
                for lang, group_rcpts in (notifier._by_language(rcpts) or {i18n.default_language(db): rcpts}).items():
                    with i18n.using(lang):
                        rep, title, text = compose()
                        body = text + "\n\n" + i18n.t("Details im angehängten PDF.") + (f"\n{link}" if link else "")
                        name = f"{'patch-report' if lang == 'en' else 'patch-bericht'}-{month}.pdf"
                        notifier.email_transport(cfg["email"], group_rcpts, title, body,
                                                 attachments=[(name, patch_pdf(rep, tz), "application/pdf")])
            else:
                with i18n.using(i18n.default_language(db)):
                    rep, title, text = compose()
                notifier.slack_transport(cfg["slack"]["webhook_url"], f"*{title}*\n{text}" + (f"\n{link}" if link else ""))
            label = rep["label"]
            done.add(ch)
        except Exception as e:  # noqa: BLE001 - nächster Lauf versucht es erneut
            errors.append(f"{'E-Mail' if ch == 'email' else 'Slack'}: {e}")
    complete = all(c in done for c in channels)
    db.set_setting(key, json.dumps({"month": month, "channels": sorted(done), "complete": complete}))
    if errors:
        return f"Bericht {month} teilweise fehlgeschlagen ({'; '.join(errors)[:300]}) – nächster Lauf versucht es erneut"
    return f"Bericht {label} versendet ({', '.join('E-Mail mit PDF' if c == 'email' else 'Slack' for c in channels)})"
