"""Abweichungserkennung: Soll-Zustand (Profil) vs. Ist-Zustand und Versions-Streuung in der Flotte."""

from __future__ import annotations

import fnmatch
import re
import time
from collections import defaultdict

from . import firewall, minversions, versions
from .db import Database
from .plural import count as pl_count

# Abweichungen vom Profil (im Gegensatz zu Betriebszuständen wie Updates/Neustart)
DRIFT_KINDS = ("missing", "forbidden", "version", "os", "kernel", "profile", "container", "user", "admin",
               "service", "dns", "firewall_profile")


def firewall_state(db: Database, host: dict) -> tuple[dict | None, list[dict]]:
    """Firewall-Zusammenfassung des Hosts und Erreichbarkeit seiner Ports (aus der DB)."""
    row = db.one("SELECT fw_type, fw_active, fw_default_in FROM hosts WHERE id = ?", (host["id"],)) or {}
    fw = None if row.get("fw_type") is None else {
        "type": row["fw_type"], "active": bool(row["fw_active"]), "default_incoming": row["fw_default_in"]}
    exposure = db.query("SELECT proto, address, port, process, exposure, exposure_detail FROM listening_ports "
                        "WHERE host_id = ? AND exposure != ''", (host["id"],))
    return fw, exposure


def lines_of(text: str | None) -> list[str]:
    return [x for x in (line.split("#", 1)[0].strip() for line in (text or "").splitlines()) if x]

REQ_RE = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9+._:-]*)\s*(?:(==|=|>=|<=|>|<|!=)\s*(\S+))?\s*$")


def parse_requirements(text: str) -> list[tuple[str, str | None, str | None]]:
    """Eine Anforderung pro Zeile: `nginx`, `nginx>=1.24`, `openssl=3.0.13-0ubuntu3.4`. `#` = Kommentar."""
    reqs = []
    for line in (text or "").splitlines():
        line = line.split("#", 1)[0].strip()
        if not line:
            continue
        m = REQ_RE.match(line)
        if m:
            reqs.append((m.group(1), m.group(2), m.group(3)))
    return reqs


def _ver(v) -> tuple:
    return tuple(int(x) for x in re.findall(r"\d+", str(v or "")))


def issue_key(i: dict) -> str:
    """Schlüssel einer Auffälligkeit für „Bestätigen“ – ändert sich die Meldung (z. B. neue Version), gilt sie
    wieder als offen."""
    return f"{i['kind']}:{i['message']}"[:300]


def drift_count(issues: list[dict]) -> int:
    """Abweichungen vom Profil, die zählen (Zeilenfarbe, Kennzahlen): ohne Hinweise und bestätigte."""
    return sum(1 for i in issues if i["kind"] in DRIFT_KINDS and i["severity"] != "info" and not i.get("acked"))


def flavor_for(host: dict) -> str:
    return versions.flavor_for(host.get("pkg_manager"))


def socket_activated(host: dict, name: str, sv: dict) -> bool:
    """Dienst startet über Socket-Aktivierung, obwohl der Agent das (vor 0.11.14) nicht meldet: SSH ab Ubuntu 22.10
    läuft über ssh.socket – ssh.service ist dort absichtlich „disabled“ und startet bei der ersten Verbindung."""
    return (name == "ssh" and sv.get("enabled") == "disabled" and (host.get("os_id") or "") == "ubuntu"
            and _ver(host.get("os_version")) >= (22, 10))


def same_os_version(have: str | None, wanted: str) -> bool:
    """Gleiche OS-Version – so genau, wie der Host sie meldet: Ubuntu nennt in VERSION_ID nur „24.04“ (ohne
    Punktstand .1/.2 …), Debian nur „12“. Profil „26.04.1“ passt also zu „26.04“, „24.04“ aber nicht."""
    if not have:
        return False
    if have == wanted:
        return True
    h, w = _ver(have), _ver(wanted)
    return bool(h) and len(h) < len(w) and w[:len(h)] == h


KERNEL_OP_RE = re.compile(r"^\s*(>=|<=|>|<|==|=)\s*([0-9][0-9.]*)\s*$")


def kernel_matches(kernel: str, pattern: str) -> bool:
    """Kernel-Vorgabe im Profil: Muster wie „6.8.*“ oder Mindest-/Höchstversion wie „>=7.0“ (verglichen wird der
    Zahlenanfang des Kernels, z. B. 6.8.0 aus 6.8.0-45-generic)."""
    m = KERNEL_OP_RE.match(pattern or "")
    if not m:
        return fnmatch.fnmatch(kernel, pattern.strip())
    op, want = m.groups()
    have = _ver(re.match(r"[0-9.]*", kernel).group(0).strip("."))
    want_t = _ver(want)
    n = max(len(have), len(want_t))
    have, want_t = have + (0,) * (n - len(have)), want_t + (0,) * (n - len(want_t))
    return {">=": have >= want_t, "<=": have <= want_t, ">": have > want_t, "<": have < want_t,
            "==": have == want_t, "=": have == want_t}[op]


def profile_drift(db: Database, host: dict, profile: dict | None = None) -> list[dict]:
    """Abweichungen eines Hosts gegenüber seinem Profil. Proxmox-Nodes haben keins (feste Kategorie, nur Abgleich)."""
    if host.get("pve_node"):
        return []
    if profile is None:
        if not host.get("profile"):
            return []
        profile = db.get_profile(host["profile"])
        if not profile:
            return [{"kind": "profile", "severity": "warning",
                     "message": f"Profil '{host['profile']}' existiert nicht"}]
    if not host.get("last_report"):
        return []

    issues: list[dict] = []
    flavor = flavor_for(host)
    installed: dict[str, str] = {}
    # nur die im Profil genannten Pakete laden (nicht alle ~2000 des Hosts – das Dashboard prüft jeden Host)
    wanted = sorted({n for n, _, _ in parse_requirements(profile.get("required_packages", ""))}
                    | {n for n, _, _ in parse_requirements(profile.get("forbidden_packages", ""))})
    for i in range(0, len(wanted), 500):
        chunk = wanted[i:i + 500]
        for p in db.query(f"SELECT name, version FROM packages WHERE host_id = ? AND name IN "
                          f"({','.join('?' * len(chunk))})", (host["id"], *chunk)):
            installed.setdefault(p["name"], p["version"])

    if profile.get("os_id") and host.get("os_id") and profile["os_id"] != host["os_id"]:
        issues.append({"kind": "os", "severity": "critical",
                       "message": f"Betriebssystem {host['os_id']} statt {profile['os_id']}"})
    if profile.get("os_version") and not same_os_version(host.get("os_version"), profile["os_version"]):
        if _ver(host.get("os_version")) > _ver(profile["os_version"]):
            # neuer als im Profil (z. B. 26.04 statt 24.04): kein Problem, nur ein Hinweis
            issues.append({"kind": "os", "severity": "info",
                           "message": f"OS-Version {host.get('os_version')} (neuer als {profile['os_version']} im Profil)"})
        else:
            issues.append({"kind": "os", "severity": "warning",
                           "message": f"OS-Version {host.get('os_version')} statt {profile['os_version']}"})
    if profile.get("kernel_pattern") and host.get("kernel") and \
            not kernel_matches(host["kernel"], profile["kernel_pattern"]):
        issues.append({"kind": "kernel", "severity": "warning",
                       "message": f"Kernel {host['kernel']} passt nicht zu {profile['kernel_pattern']}"})

    for name, op, wanted in parse_requirements(profile.get("required_packages", "")):
        have = installed.get(name)
        if have is None:
            issues.append({"kind": "missing", "severity": "critical", "package": name,
                           "message": f"Paket {name} fehlt"})
        elif op and wanted and not versions.satisfies(have, op, wanted, flavor):
            issues.append({"kind": "version", "severity": "warning", "package": name,
                           "message": f"{name} {have} erfüllt nicht {op} {wanted}"})

    required_containers = [line.split("#", 1)[0].strip() for line in
                           (profile.get("required_containers") or "").splitlines()]
    required_containers = [n for n in required_containers if n]
    if required_containers:
        running = {r["name"]: r for r in db.query(
            "SELECT name, state, problem FROM containers WHERE host_id = ?", (host["id"],))}
        for name in required_containers:
            ct = running.get(name)
            if not ct:
                issues.append({"kind": "container", "severity": "critical", "container": name,
                               "message": f"Container {name} fehlt"})
            elif ct["state"] != "running":
                issues.append({"kind": "container", "severity": "critical", "container": name,
                               "message": f"Container {name} läuft nicht ({ct['state']})"})

    accounts = None
    if profile.get("required_users") or profile.get("forbidden_users") or profile.get("allowed_admins"):
        accounts = {r["name"]: r for r in db.query("SELECT name, admin, system FROM host_users WHERE host_id = ?",
                                                   (host["id"],))}
    if accounts:
        for name in lines_of(profile.get("required_users")):
            if name not in accounts:
                issues.append({"kind": "user", "severity": "critical", "user": name, "missing": True,
                               "message": f"Benutzerkonto {name} fehlt"})
        for name in lines_of(profile.get("forbidden_users")):
            if name in accounts:
                issues.append({"kind": "user", "severity": "critical", "user": name,
                               "message": f"Unerwünschtes Benutzerkonto {name} vorhanden"})
        allowed = set(lines_of(profile.get("allowed_admins")))
        if allowed:
            for name, row in sorted(accounts.items()):
                if row["admin"] and name != "root" and name not in allowed:
                    issues.append({"kind": "admin", "severity": "critical", "user": name,
                                   "message": f"{name} hat Admin-Rechte, ist aber nicht freigegeben"})

    if profile.get("required_services") or profile.get("forbidden_services"):
        svcs = {r["name"]: r for r in db.query("SELECT name, enabled, active, sub FROM services WHERE host_id = ?",
                                               (host["id"],))}
        if svcs:  # nur prüfen, wenn der Agent Dienste meldet
            for name in lines_of(profile.get("required_services")):
                sv = svcs.get(name)
                if not sv:
                    issues.append({"kind": "service", "severity": "critical", "service": name, "missing": True,
                                   "message": f"Dienst {name} fehlt"})
                elif sv["sub"] == "socket":
                    pass            # Socket-Aktivierung (z. B. ssh.socket): startet bei der ersten Verbindung
                elif sv["active"] != "active":
                    issues.append({"kind": "service", "severity": "critical", "service": name,
                                   "message": f"Dienst {name} läuft nicht ({sv['active']})"})
                elif sv["enabled"] not in ("enabled", "static", "alias", "indirect", "generated", "socket") \
                        and not socket_activated(host, name, sv):
                    issues.append({"kind": "service", "severity": "warning", "service": name,
                                   "message": f"Dienst {name} startet nicht automatisch ({sv['enabled']})"})
            for name in lines_of(profile.get("forbidden_services")):
                sv = svcs.get(name)
                if sv and (sv["active"] == "active" or sv["enabled"] in ("enabled", "socket") or sv["sub"] == "socket"):
                    issues.append({"kind": "service", "severity": "critical", "service": name, "forbidden": True,
                                   "message": f"Unerwünschter Dienst {name} ist aktiv/aktiviert"})

    expected_dns = lines_of(profile.get("expected_dns"))
    facts = host["facts"] if "facts" in host else ((db.get_host(host["id"]) or {}).get("facts") or {}) \
        if expected_dns else {}
    dns = (facts.get("net") or {}).get("dns") or {}
    if expected_dns and dns.get("servers") is not None and dns.get("servers") != expected_dns:
        issues.append({"kind": "dns", "severity": "warning",
                       "message": f"DNS-Server {', '.join(dns.get('servers') or ['–'])} statt {', '.join(expected_dns)}"})

    if (profile.get("firewall_required") or "").strip() or (profile.get("allowed_ports") or "").strip():
        fw, exposure = firewall_state(db, host)
        if fw is not None or exposure:
            for i in firewall.profile_issues(profile, fw, exposure):
                i["kind"] = "firewall_profile"
                issues.append(i)

    for name, _, _ in parse_requirements(profile.get("forbidden_packages", "")):
        if name in installed:
            issues.append({"kind": "forbidden", "severity": "critical", "package": name,
                           "message": f"Unerwünschtes Paket {name} ({installed[name]}) installiert"})
    return issues


SETUP_GRACE = 10 * 60          # nach dem letzten Einrichtungs-Job (Neustart, erste Meldung danach)
SETUP_MAX = 6 * 3600           # hängt die Einrichtung länger, gelten wieder alle Prüfungen


def is_vm(host: dict) -> bool:
    facts = host.get("facts") if isinstance(host.get("facts"), dict) else {}
    return ((facts.get("hardware") or {}).get("virtualization") or "none") not in ("none", "unknown", "")


def harmless_failed_unit(host: dict, unit: str, db: Database | None = None) -> bool:
    """Fehlgeschlagene Unit ohne Bedeutung: fwupd-refresh auf einer VM (keine Firmware zum Aktualisieren)."""
    if str(unit).removesuffix(".service") != "fwupd-refresh":
        return False
    if not isinstance(host.get("facts"), dict) and db is not None:      # Host-Liste: Fakten nachladen
        host = db.get_host(host["id"]) or host
    return is_vm(host)


def setup_phase(db: Database, host_id: str | None, now: int | None = None) -> dict | None:
    """Neue Maschine wird gerade nach ihrem Bauplan eingerichtet (Pakete, Benutzer, Firewall, Updates, Neustart)?
    Dann sind Firewall aus, Neustart nötig, fehlende Pakete usw. erwartete Zwischenstände – keine Auffälligkeiten.
    -> {"open": offene Jobs, "until": Ende der Phase} oder None."""
    if not host_id:
        return None
    now = now or int(time.time())
    r = db.one("SELECT SUM(status IN ('pending', 'running')) AS open, MIN(created_at) AS started, "
               "MAX(finished_at) AS last FROM jobs WHERE host_id = ? AND created_by = 'bauplan'", (host_id,))
    if not r or r["started"] is None or now - r["started"] > SETUP_MAX:
        return None
    if r["open"]:
        return {"open": int(r["open"]), "until": None}
    until = (r["last"] or 0) + SETUP_GRACE
    return {"open": 0, "until": until} if now < until else None


def host_issues(db: Database, host: dict, offline_after: int, now: int, include_acked: bool = False) -> list[dict]:
    """Alle Auffälligkeiten eines Hosts (Profil-Drift + Betriebszustand). Bestätigte fehlen – außer mit
    include_acked (dann mit acked=True und ack={note, by, at}). Während der Einrichtung einer neuen Maschine
    (setup_phase) gibt es keine – die Zwischenstände sind erwartet."""
    if setup_phase(db, host.get("id"), now):
        return []
    issues = _host_issues(db, host, offline_after, now)
    acks = {a["akey"]: a for a in db.query("SELECT akey, note, created_by, created_at FROM drift_acks "
                                           "WHERE host_id = ?", (host["id"],))} if host.get("id") else {}
    out = []
    for i in issues:
        i["key"] = issue_key(i)
        a = acks.get(i["key"])
        if a:
            if not include_acked:
                continue
            i["acked"] = True
            i["ack"] = {"note": a["note"], "by": a["created_by"], "at": a["created_at"]}
        out.append(i)
    return out


def ack_issue(db: Database, host_id: str, key: str, note: str, user: str) -> None:
    db.execute("INSERT INTO drift_acks(host_id, akey, note, created_by, created_at) VALUES(?, ?, ?, ?, ?) "
               "ON CONFLICT(host_id, akey) DO UPDATE SET note = excluded.note, created_by = excluded.created_by, "
               "created_at = excluded.created_at", (host_id, key[:300], note.strip()[:300], user, int(time.time())))


def unack_issue(db: Database, host_id: str, key: str) -> bool:
    return bool(db.execute("DELETE FROM drift_acks WHERE host_id = ? AND akey = ?", (host_id, key)).rowcount)


def _host_issues(db: Database, host: dict, offline_after: int, now: int) -> list[dict]:
    issues = profile_drift(db, host)
    from .health import host_issues as health_issues
    issues += [{"kind": i["kind"], "severity": i["severity"], "message": i["message"]}
               for i in health_issues(db, host["id"])]
    if host.get("last_seen") and now - host["last_seen"] > offline_after:
        issues.append({"kind": "offline", "severity": "critical", "message": "Host meldet sich nicht"})
    if host.get("reboot_required"):
        issues.append({"kind": "reboot", "severity": "warning", "message": "Neustart erforderlich"})
    from . import serviceaccess
    access = {}                       # Dienstzugänge: Systemkonto mit Schlüssel ist dort gewollt, Abweichungen nicht
    for e in serviceaccess.reported(host):
        access[e["name"]] = e
        for p in e["problems"]:
            issues.append({"kind": "service_access",
                           "severity": "critical" if p["code"] in serviceaccess.OPEN_CODES else "warning",
                           "message": f"Dienstzugang {e['name']}: {p['text']}"})
    for u in db.query("SELECT name, password, login, system, key_count FROM host_users WHERE host_id = ?",
                      (host["id"],)):
        if u["password"] == "empty" and u["login"]:
            issues.append({"kind": "account", "severity": "critical",
                           "message": f"Konto {u['name']} hat ein leeres Passwort"})
        if u["system"] and u["key_count"] and u["name"] != "root" and u["name"] not in access:
            issues.append({"kind": "account", "severity": "warning",
                           "message": f"Systemkonto {u['name']} hat {pl_count(u['key_count'], 'SSH-Key|SSH-Keys')}"})
    for d in db.query(
            "SELECT a.address, GROUP_CONCAT(h.hostname, ', ') AS others FROM ip_addresses a "
            "JOIN ip_addresses b ON b.address = a.address AND b.host_id != a.host_id AND b.virtual = 0 "
            "AND b.scope = 'global' JOIN hosts h ON h.id = b.host_id "
            "WHERE a.host_id = ? AND a.virtual = 0 AND a.scope = 'global' GROUP BY a.address", (host["id"],)):
        issues.append({"kind": "duplicate_ip", "severity": "critical",
                       "message": f"IP-Adresse {d['address']} wird auch von {d['others']} verwendet"})
    issues += minversions.host_issues(db, host)
    fw, exposure = firewall_state(db, host)
    if fw is not None:
        from .baseline import excepted_hosts
        issues += firewall.issues(fw, exposure, host["id"] in excepted_hosts(db, "firewall"))
    failed = len([r for r in db.query("SELECT name FROM services WHERE host_id = ? AND active = 'failed'", (host["id"],))
                  if not harmless_failed_unit(host, r["name"], db)])
    if failed:
        issues.append({"kind": "service_failed", "severity": "warning",
                       "message": ("1 fehlgeschlagener Dienst" if failed == 1 else f"{failed} fehlgeschlagene Dienste")})
    if host.get("container_problems"):
        issues.append({"kind": "container_problem", "severity": "critical",
                       "message": f"{host['container_problems']} Container mit Problemen"})
    if host.get("security_count"):
        issues.append({"kind": "security", "severity": "critical",
                       "message": f"{pl_count(host['security_count'], 'Sicherheitsupdate|Sicherheitsupdates')} ausstehend"})
    return issues


def fleet_version_spread(db: Database, min_hosts: int = 2, only_os: str | None = None) -> list[dict]:
    """Pakete, die innerhalb derselben OS-Version auf verschiedenen Hosts in unterschiedlichen Versionen
    installiert sind. Liefert pro Paket/OS die Versionen mit Hostliste und die neueste Version."""
    # nur Pakete mit mehr als einer Version je OS-Version laden; über die Lese-Verbindung (blockiert nichts)
    rows = db.query_ro(
        "WITH spread AS (SELECT h.os_id, h.os_version, h.pkg_manager, p.name FROM packages p "
        "JOIN hosts h ON h.id = p.host_id GROUP BY h.os_id, h.os_version, h.pkg_manager, p.name "
        "HAVING COUNT(DISTINCT p.version) > 1) "
        "SELECT p.name, p.version, h.id AS host_id, h.hostname, h.os_id, h.os_version, h.pkg_manager "
        "FROM spread s JOIN packages p ON p.name = s.name JOIN hosts h ON h.id = p.host_id "
        "AND h.os_id IS s.os_id AND h.os_version IS s.os_version AND h.pkg_manager IS s.pkg_manager")
    groups: dict[tuple[str, str, str], dict[str, list]] = defaultdict(lambda: defaultdict(list))
    flavors: dict[tuple[str, str, str], str] = {}
    for r in rows:
        os_key = f"{r['os_id']} {r['os_version']}"
        if only_os and os_key != only_os:
            continue
        key = (os_key, r["name"], r["pkg_manager"] or "")
        groups[key][r["version"]].append({"id": r["host_id"], "hostname": r["hostname"]})
        flavors[key] = versions.flavor_for(r["pkg_manager"])

    result = []
    for key, by_version in groups.items():
        if len(by_version) < 2:
            continue
        host_total = sum(len(h) for h in by_version.values())
        if host_total < min_hosts:
            continue
        ordered = versions.sort_versions(by_version.keys(), flavors[key], reverse=True)
        result.append({
            "os": key[0],
            "name": key[1],
            "newest": ordered[0],
            "versions": [{"version": v, "hosts": sorted(by_version[v], key=lambda h: h["hostname"])}
                         for v in ordered],
            "behind": sum(len(by_version[v]) for v in ordered[1:]),
        })
    result.sort(key=lambda r: (-r["behind"], r["os"], r["name"]))
    return result
