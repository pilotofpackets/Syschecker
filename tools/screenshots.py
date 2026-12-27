#!/usr/bin/env python3
"""Screenshots der wichtigsten Seiten mit Beispieldaten – für Doku und README.

Startet den Server aus diesem Checkout mit frischer Datenbank, legt Beispieldaten an (Server und Clients mit
Agent-Berichten, Sicherheitsmeldungen, CIS-Ergebnisse, eine nachgebaute Proxmox-Umgebung, Jobs, Verläufe) und
fotografiert die wichtigsten Seiten mit Playwright (Node) in ``docs/screenshots/aktuell/``.

    python3 tools/screenshots.py                 # -> docs/screenshots/aktuell/*.png
    python3 tools/screenshots.py --serve         # nur Server mit Beispieldaten (http://127.0.0.1:8777, admin/demo-1234)

Voraussetzung: Python-Abhängigkeiten des Servers, openssl (für die nachgebaute Proxmox-API) und Node mit Playwright
(``npm i -g playwright && npx playwright install chromium``). Alle Daten sind erfunden.
"""

from __future__ import annotations

import argparse
import json
import math
import os
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(REPO / "server"), str(REPO / "agent"), str(REPO / "tests")]

ADMIN, PASSWORD = "admin", "demo-1234"
GiB = 1 << 30

# Seite -> (Datei, Pfad, Beschreibung); Pfade mit {host}/{client} werden ersetzt
PAGES = [
    ("01-dashboard", "/dashboard", "Übersicht: Lage der Flotte"),
    ("02-server", "/servers", "Maschinen: Server mit Zustand, Updates, Lücken"),
    ("03-host", "/hosts/{host}", "Eine Maschine: Zustand, Schnellaktionen, Reiter"),
    ("04-host-updates", "/hosts/{host}?tab=updates", "Updates einer Maschine"),
    ("05-host-leistung", "/hosts/{host}?tab=perf", "Verläufe: CPU, RAM, Platte, Antwortzeit"),
    ("06-jobs", "/jobs", "Updates & Jobs: alle Aktivitäten"),
    ("07-zeitplaene", "/schedules", "Zeitpläne und Wartungsfenster"),
    ("08-grundschutz", "/baseline", "Sicherheit: Grundschutz"),
    ("09-cis", "/cis", "Sicherheit: CIS-Abgleich der Flotte"),
    ("10-cis-host", "/hosts/{host}?tab=cis", "CIS-Abgleich einer Maschine"),
    ("11-luecken", "/vulns", "Sicherheit: bekannte Sicherheitslücken"),
    ("12-clients", "/clients", "Clients (Arbeitsplätze)"),
    ("13-inventar", "/inventory", "Inventar aller Rechner"),
    ("14-proxmox-vms", "/vms", "Proxmox: VMs aller Umgebungen"),
    ("15-proxmox-zustand", "/proxmox-health", "Proxmox: Nodes, Storage, Updates der Nodes"),
    ("16-vm-sicherung", "/vm-policies", "VM-Sicherung: Pläne und Sicherungsziele (PBS, Restic, Borg …)"),
    ("17-sicherungs-uebersicht", "/backups", "Sicherungs-Übersicht: Ist jede VM gesichert (3-2-1)?"),
    ("18-bauplan", "/plans/new", "Neuer Host per Bauplan"),
    ("19-aufnehmen", "/provisioning", "Maschinen aufnehmen (Linux, Windows, Mac, iPhone/iPad)"),
    ("20-berichte", "/reports", "Berichte & Export"),
    ("21-git", "/git", "Git-Projekte: Stand auf allen Maschinen"),
    ("22-einrichtung", "/setup", "Geführte Einrichtung nach der ersten Anmeldung"),
    ("23-benutzer", "/users", "Benutzer & Rollen, auch mit Ablaufdatum"),
]


def report(name: str, *, os_id="ubuntu", os_version="24.04", kernel="6.8.0-48-generic", reboot=False, updates=(),
           disk_used=40, failed=(), docker=None, certs=(), role_ip="10.0.0", ip_last=5, cpu="Intel Xeon E-2388G",
           packages=None, permit_root="no", fw=True, users=None, load=0.4, mem_free_pct=50):
    from conftest import make_report
    r = make_report(name, kernel=kernel, reboot=reboot, os_version=os_version, updates=list(updates), packages=packages or [
        {"name": "openssl", "version": "3.0.13-0ubuntu3.1", "arch": "amd64"},
        {"name": "libssl3t64", "version": "3.0.13-0ubuntu3.1", "arch": "amd64", "source": "openssl"},
        {"name": "curl", "version": "8.5.0-2ubuntu10.6", "arch": "amd64"},
        {"name": "nginx", "version": "1.24.0-2ubuntu7", "arch": "amd64"},
        {"name": "openssh-server", "version": "1:9.6p1-3ubuntu13.5", "arch": "amd64"},
        {"name": "postgresql-16", "version": "16.4-0ubuntu0.24.04.2", "arch": "amd64"}])
    pretty = {"ubuntu": f"Ubuntu {os_version} LTS", "debian": f"Debian GNU/Linux {os_version}",
              "rocky": f"Rocky Linux {os_version}"}.get(os_id, f"{os_id} {os_version}")
    r["os"] = {"id": os_id, "version_id": os_version, "pretty_name": pretty}
    r["agent_version"] = "0.11.25"
    if kernel == "6.8.0-48-generic":              # Kernel passend zum System
        kernel = {"debian": "6.1.0-28-amd64", "rocky": "5.14.0-427.42.1.el9_4.x86_64"}.get(
            os_id, "5.15.0-126-generic" if os_version == "22.04" else kernel)
        r["kernel"] = {"release": kernel, "installed": [kernel]}
    r["hardware"] = {"cpu": {"model": cpu, "cores": 8}, "memory_kb": 16 * 1024 * 1024, "vendor": "QEMU",
                     "product": "Standard PC (Q35 + ICH9, 2009)", "virtualization": "kvm"}
    r["disks"] = [{"device": "/dev/sda2", "mount": "/", "fstype": "ext4", "total": 100 * GiB,
                   "used": disk_used * GiB, "free": (100 - disk_used) * GiB, "inodes_total": 6553600,
                   "inodes_free": 6000000}]
    r["network"] = [{"iface": "eth0", "address": f"{role_ip}.{ip_last}", "family": "inet",
                     "mac": f"bc:24:11:aa:00:{ip_last:02x}"}]
    r["failed_units"] = list(failed)
    r["certs"] = list(certs)
    r["resources"] = {"load": [load, load * 0.8, load * 0.6], "cores": 8, "mem_total_kb": 16 * 1024 * 1024,
                      "mem_available_kb": int(16 * 1024 * 1024 * mem_free_pct / 100), "swap_total_kb": 0,
                      "swap_free_kb": 0, "cpu_percent": round(load * 12, 1)}
    r["services"] = [{"name": "nginx.service", "active": "active", "sub": "running", "enabled": "enabled",
                      "description": "A high performance web server"},
                     {"name": "ssh.service", "active": "active", "sub": "running", "enabled": "enabled"}]
    r["users"] = users or [
        {"name": "ops", "uid": 1000, "shell": "/bin/bash", "password": "set", "login": True, "admin": True},
        {"name": "root", "uid": 0, "shell": "/bin/bash", "password": "locked", "login": True, "system": True}]
    r["net"] = {"interfaces": [{"name": "eth0", "mac": f"bc:24:11:aa:00:{ip_last:02x}", "physical": True,
                                "addresses": [{"family": "inet", "address": f"{role_ip}.{ip_last}", "prefix": 24,
                                               "scope": "global"}]}],
                "routes": [{"dst": "default", "gateway": f"{role_ip}.1", "family": "inet"}],
                "listening": [{"proto": "tcp", "address": "0.0.0.0", "port": 22, "process": "sshd"},
                              {"proto": "tcp", "address": "0.0.0.0", "port": 443, "process": "nginx"}],
                "dns": {"servers": [f"{role_ip}.53"], "search": ["firma.lan"]},
                "firewall": {"type": "nftables", "active": fw, "default_in": "drop" if fw else "accept"}}
    r["hardening"] = {"sshd": {"port": "22", "permitrootlogin": permit_root, "passwordauthentication": "no",
                               "kbdinteractiveauthentication": "no", "permitemptypasswords": "no",
                               "x11forwarding": "no"}}
    r["autoupdate"] = {"tool": "unattended-upgrades", "enabled": True, "detail": "nur Sicherheitsupdates"}
    r["time"] = {"synced": True, "ntp": True, "timezone": "Europe/Berlin"}
    if docker:
        r["docker"] = docker
    return r


SEC = [
    {"name": "openssl", "current_version": "3.0.13-0ubuntu3.1", "new_version": "3.0.13-0ubuntu3.5", "arch": "amd64",
     "source": "noble-security", "security": True},
    {"name": "libssl3t64", "current_version": "3.0.13-0ubuntu3.1", "new_version": "3.0.13-0ubuntu3.5",
     "arch": "amd64", "source": "noble-security", "security": True},
    {"name": "linux-image-generic", "current_version": "6.8.0.48.48", "new_version": "6.8.0.51.51", "arch": "amd64",
     "source": "noble-security", "security": True},
]
NORMAL = [
    {"name": "curl", "current_version": "8.5.0-2ubuntu10.6", "new_version": "8.5.0-2ubuntu10.7", "arch": "amd64",
     "source": "noble-updates", "security": False},
    {"name": "nginx", "current_version": "1.24.0-2ubuntu7", "new_version": "1.24.0-2ubuntu7.1", "arch": "amd64",
     "source": "noble-updates", "security": False},
]
PHASED = [{"name": "linux-headers-generic", "current_version": "6.8.0.48.48", "new_version": "6.8.0.51.51",
           "arch": "amd64", "source": "noble-updates", "security": False, "held_back": "phased"}]
DOCKER = {"available": True, "engine": "docker", "containers": [
    {"id": "1", "name": "grafana", "image": "grafana/grafana:11.3.0", "image_digest": "sha256:" + "a" * 64,
     "state": "running", "health": "healthy", "update_available": True, "compose_project": "monitoring"},
    {"id": "2", "name": "prometheus", "image": "prom/prometheus:v2.55.0", "state": "running", "health": "healthy",
     "compose_project": "monitoring"},
    {"id": "3", "name": "uptime-kuma", "image": "louislam/uptime-kuma:1", "state": "exited", "exit_code": 1,
     "restart_policy": "unless-stopped"}]}


def seed(app, tmp: Path) -> dict:  # noqa: C901 - Beispieldaten am Stück
    from fastapi.testclient import TestClient
    from syschecker_server import cis, vulns
    from test_vulns import FakeOsv, USN

    db = app.state.db
    db.set_setting("setup_dismissed", "1")                 # Einrichtungs-Hinweis nicht im Bild
    api = TestClient(app)
    api.headers["Authorization"] = "Bearer api-demo"

    # Sicherheitsmeldungen (nachgebaute OSV-Quelle)
    osv = FakeOsv()
    osv.add("Ubuntu", USN, "2026-11-01T10:00:00Z")
    osv.add("Ubuntu", {"id": "USN-9012-1", "summary": "curl vulnerabilities", "published": "2026-11-10T00:00:00Z",
                       "upstream": ["CVE-2026-4411"],
                       "affected": [{"package": {"name": "curl", "ecosystem": "Ubuntu:24.04:LTS"},
                                     "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"},
                                                                                 {"fixed": "8.5.0-2ubuntu10.7"}]}]}]},
            "2026-11-10T10:00:00Z")
    vulns.sync(db, buckets=["Ubuntu"], fetch=osv)

    cert = {"subject": "shop.firma.de", "issuer": "R11", "names": ["shop.firma.de"], "serial": "ab",
            "not_after": int(time.time() + 9 * 86400), "not_before": 0, "ca": False,
            "source": "/etc/nginx/ssl/shop.crt"}
    machines = [
        ("web01", dict(updates=SEC + NORMAL, docker=DOCKER, certs=[cert], ip_last=11, load=0.9)),
        ("web02", dict(updates=NORMAL + PHASED, ip_last=12, disk_used=93, reboot=True, load=0.5)),
        ("proxy01", dict(updates=PHASED, ip_last=2, load=0.2)),
        ("db01", dict(os_id="ubuntu", os_version="22.04", updates=SEC[:1], ip_last=21, disk_used=71, load=1.8,
                      mem_free_pct=12)),
        ("mail01", dict(os_id="debian", os_version="12", ip_last=25, permit_root="yes", fw=False,
                        failed=["postfix.service"])),
        ("git01", dict(ip_last=30)),
        ("backup01", dict(os_id="rocky", os_version="9.4", ip_last=40, disk_used=81)),
        ("lxws01", dict(role_ip="10.50.1", ip_last=101, updates=NORMAL)),
        ("lxws02", dict(role_ip="10.50.1", ip_last=102)),
        ("lxws03", dict(role_ip="10.50.1", ip_last=103, updates=SEC[:2])),
    ]
    hosts = {}
    for name, kw in machines:
        r = api.post("/api/v1/agent/enroll", json={"enroll_token": "enroll-demo", "machine_id": name + "-mid",
                                                   "hostname": name})
        creds = r.json()
        a = TestClient(app)
        a.headers["Authorization"] = f"Bearer {creds['agent_token']}"
        r = a.post("/api/v1/agent/report", json=report(name, **kw))
        assert r.status_code == 200, r.text
        hosts[name] = (creds["host_id"], a)
    for name in ("lxws01", "lxws02", "lxws03"):
        db.execute("UPDATE hosts SET role = 'client' WHERE id = ?", (hosts[name][0],))

    # Jobs: erledigt, fehlgeschlagen, wartend auf ein Backup, ausstehend
    def job(name, jtype, params=None, result=None, output=""):
        hid, a = hosts[name]
        jid = db.create_job(hid, jtype, params or {}, created_by="admin")
        if result:
            for j in a.get("/api/v1/agent/jobs").json()["jobs"]:
                a.post(f"/api/v1/agent/jobs/{j['id']}", json={"status": result, "exit_code": 0 if result == "success"
                                                              else 100, "output": output})
        return jid
    job("proxy01", "upgrade", {"security_only": True}, "success", "3 Pakete aktualisiert.\n")
    job("git01", "refresh", {}, "success", "Inventar wird neu gemeldet.\n")
    job("mail01", "install", {"packages": ["fail2ban"]}, "failed",
        "E: Unable to locate package fail2ban-extra\n")
    jid = db.create_job(hosts["web02"][0], "upgrade", {"security_only": True},
                        created_by="Zeitplan: Sicherheitsupdates jede Nacht")
    db.execute("UPDATE jobs SET pre_snapshot = 'waiting:backup', pre_snapshot_at = ?, lock_wait_since = ? WHERE id = ?",
               (int(time.time()), int(time.time()) - 540, jid))
    db.create_job(hosts["db01"][0], "upgrade", {}, created_by="admin")

    # Zeitplan und Wartungsfenster
    r = api.post("/api/v1/schedules", json={"name": "Sicherheitsupdates jede Nacht", "job_type": "upgrade",
                                            "target": "security", "role": "server", "security_only": True,
                                            "days": [0, 1, 2, 3, 4, 5, 6], "time": "02:45"})
    assert r.status_code == 200, r.text
    r = api.post("/api/v1/schedules", json={"name": "Clients: Updates mittags", "job_type": "upgrade",
                                            "target": "updates", "role": "client", "days": [1, 3], "time": "12:15"})
    assert r.status_code == 200, r.text

    # CIS: Prüfinhalt (Beispiel-Datastream) und Ergebnisse
    from test_cis import datastream
    with tempfile.NamedTemporaryFile(suffix="-ds.xml", delete=False) as f:
        f.write(datastream())
    for product in ("ubuntu2404", "ubuntu2204", "debian12"):
        cis.import_file(db, f.name, f"ssg-{product}-ds.xml")
    os.unlink(f.name)
    rules = [("1.1.1.1", "kernel_module_cramfs_disabled", "Disable Mounting of cramfs", "low"),
             ("1.1.2.1", "partition_for_tmp", "Ensure /tmp Located On Separate Partition", "low"),
             ("1.3.1", "package_aide_installed", "Install AIDE", "medium"),
             ("1.6.1.3", "all_apparmor_profiles_enforced", "All AppArmor Profiles are in enforce or complain mode",
              "medium"),
             ("2.1.2", "package_avahi_removed", "Uninstall avahi Server Package", "medium"),
             ("3.3.1", "sysctl_net_ipv4_conf_all_accept_source_route", "Disable Kernel Parameter for Accepting "
              "Source-Routed Packets on all IPv4 Interfaces", "medium"),
             ("4.1.1", "package_ufw_installed", "Install ufw Package", "medium"),
             ("5.1.20", "sshd_disable_root_login", "Disable SSH Root Login", "medium"),
             ("5.1.7", "sshd_set_idle_timeout", "Set SSH Client Alive Interval", "medium"),
             ("5.3.3.2.1", "accounts_password_pam_minlen", "Ensure PAM Enforces Password Requirements - Minimum "
              "Length", "medium"),
             ("5.4.1.1", "accounts_maximum_age_login_defs", "Set Password Maximum Age", "medium"),
             ("6.2.1.1", "service_auditd_enabled", "Enable auditd Service", "high"),
             ("6.2.3.1", "audit_rules_sudoers", "Record Events When Privileged Executables Are Run", "medium"),
             ("7.1.1", "file_permissions_etc_passwd", "Verify Permissions on passwd File", "medium"),
             ("7.2.1", "accounts_password_all_shadowed", "Verify All Account Password Hashes are Shadowed", "medium")]
    base_fails = {"partition_for_tmp", "package_aide_installed"}
    for name, product, fails in (
            ("web01", "ubuntu2404", base_fails | {"service_auditd_enabled", "audit_rules_sudoers",
                                                  "accounts_password_pam_minlen"}),
            ("web02", "ubuntu2404", base_fails | {"service_auditd_enabled"}),
            ("proxy01", "ubuntu2404", base_fails),
            ("git01", "ubuntu2404", base_fails | {"service_auditd_enabled", "audit_rules_sudoers",
                                                  "sshd_set_idle_timeout", "accounts_maximum_age_login_defs",
                                                  "kernel_module_cramfs_disabled"}),
            ("db01", "ubuntu2204", base_fails | {"accounts_maximum_age_login_defs"}),
            ("mail01", "debian12", base_fails | {"sshd_disable_root_login", "package_ufw_installed",
                                                 "service_auditd_enabled", "audit_rules_sudoers",
                                                 "sshd_set_idle_timeout", "accounts_password_pam_minlen",
                                                 "accounts_maximum_age_login_defs"}),
            ("lxws01", "ubuntu2404", base_fails | {"accounts_maximum_age_login_defs"}),
            ("lxws02", "ubuntu2404", base_fails),
            ("lxws03", "ubuntu2404", base_fails | {"sshd_set_idle_timeout"})):
        items = [{"id": rid, "t": title, "r": "fail" if rid in fails else "pass", "s": sev, "c": [no]}
                 for no, rid, title, sev in rules]
        items.append({"id": "all_apparmor_profiles_enforced", "t": "AppArmor profiles", "r": "notchecked",
                      "s": "medium", "c": ["1.6.1.4"]})
        profile = "cis_level1_workstation" if name.startswith("lxws") else "cis_level1_server"
        cis.store_result(db, db.get_host(hosts[name][0]), {"product": product, "profile": profile,
                                                          "version": "0.1.82", "rules": items, "duration": 164})
    cis.set_exception(db, hosts["proxy01"][0], "package_aide_installed", "Wazuh-FIM statt AIDE", "admin")

    # Verläufe der letzten 24 Stunden
    now = int(time.time())
    with db.tx() as c:
        for name, base in (("web01", 22), ("db01", 55), ("web02", 15)):
            hid = hosts[name][0]
            for i in range(288):
                ts = now - (288 - i) * 300
                hour = time.localtime(ts).tm_hour + time.localtime(ts).tm_min / 60
                day = max(0.0, math.sin((hour - 6) / 24 * 2 * math.pi))          # tagsüber mehr los
                jitter = math.sin(i * 1.7) * 2 + math.sin(i * 0.37) * 3
                c.execute("INSERT OR REPLACE INTO metric_samples(subject, ts, cpu, load, mem, disk, ping, up) "
                          "VALUES(?, ?, ?, ?, ?, ?, ?, ?)",
                          (hid, ts, round(max(2, base * 0.4 + base * day + jitter), 1),
                           round((base * 0.4 + base * day) / 25, 2), round(52 + 14 * day + jitter / 2, 1),
                           round(40 + i / 120, 1), round(0.9 + 0.3 * day + abs(math.sin(i * 0.13)) * 0.08, 2), 1))

    # Proxmox (nachgebaute API) mit VMs und Zustand
    pve = None
    if shutil.which("openssl"):
        from fake_pve import FakePve
        from test_plans import configure_pve
        pve = FakePve(tmp)
        pve.vms[100]["name"] = "win-rds01"
        pve.vms[100]["config"]["ostype"] = "win11"
        vmid = 101
        for name, kw in machines:
            last = kw.get("ip_last", 5)
            pve.vms[vmid] = {"name": name, "template": 0, "status": "running", "uptime": 86400 * 12 + vmid * 977,
                             "cpu": 0.05 + (vmid % 5) / 20, "maxcpu": 4, "mem": (3 + vmid % 4) << 30, "maxmem": 8 << 30,
                             "maxdisk": 64 << 30,
                             "config": {"net0": f"virtio=BC:24:11:AA:00:{last:02X},bridge=vmbr0",
                                        "scsi0": f"local-lvm:vm-{vmid}-disk-0"},
                             "snapshots": [{"name": "sc-auto-20261125-024512", "snaptime": int(time.time()) - 86400}]}
            vmid += 1
        pve.vms[120] = {"name": "test-alt", "template": 0, "status": "stopped", "maxcpu": 2, "maxmem": 4 << 30,
                        "maxdisk": 32 << 30, "config": {"net0": "virtio=BC:24:11:AA:00:F0,bridge=vmbr0"}}
        pve.apt_updates = [{"Package": "pve-manager"}, {"Package": "proxmox-kernel-6.8"}, {"Package": "qemu-server"}]
        root_fs = {"node": "pve1", "plugintype": "dir", "shared": 0, "status": "available",
                   "disk": 13800 << 20, "maxdisk": 100855 << 20}   # cloud-backup liegt unter /var/lib/vz wie local
        pve.storages += [dict(root_fs, storage="local", content="iso,vztmpl,backup"),
                         dict(root_fs, storage="cloud-backup", content="backup")]
        pve.storage_backups["cloud-backup"] = [
            {"volid": f"cloud-backup:backup/vzdump-qemu-{v}-2026_12_18-02_00_00.vma.zst", "size": s << 20}
            for v, s in ((101, 2310), (102, 1874))]
        web = TestClient(app)
        web.post("/login", data={"username": ADMIN, "password": PASSWORD, "next": "/"})
        configure_pve(web, pve, name="Rechenzentrum Berlin")
        api.post("/api/v1/proxmox/sync")
        api.post("/api/v1/proxmox/health/check")
        seed_backup(app, web, db, pve)
    seed_ipam(db)
    seed_pkgsearch(db, hosts["web01"][0])
    seed_git(db, {n: hosts[n][0] for n in ("web01", "web02", "git01")})
    seed_users(db)
    return {"host": hosts["web01"][0], "client": hosts["lxws01"][0], "pve": pve}


def seed_git(db, hosts: dict[str, str]) -> None:
    """Git-Projekte mit Stand: aktuell, neue Commits."""
    from syschecker_server import gitprojects
    now = int(time.time())
    for host, name, path, behind in (("web01", "shop", "/srv/shop", 0), ("web02", "shop", "/srv/shop", 2),
                                     ("git01", "doku", "/srv/doku", 0)):
        head = {"sha": "c" * 40, "subject": "Kasse: neue Zahlungsart", "time": now - 90000, "author": "Eva Muster"}
        new = [{"sha": c * 40, "subject": t, "time": now - 7200 * i, "author": "Eva Muster"}
               for i, (c, t) in enumerate((("a", "Warenkorb: Rundungsfehler behoben"), ("b", "Bilder kleiner")), 1)]
        status = gitprojects._clean_status({"branch": "main", "upstream": "origin/main", "behind": behind, "head": head,
                                            "remote": f"https://github.com/beispiel/{name}.git",
                                            "remote_head": new[0] if behind else head, "incoming": new[:behind]})
        db.execute("INSERT INTO git_projects(host_id, name, path, script, status_json, checked_at, last_pull_at, "
                   "last_pull_ok, created_at, created_by) VALUES(?, ?, ?, 'deploy.sh', ?, ?, ?, 1, ?, 'admin')",
                   (hosts[host], name, path, json.dumps(status), now - 240, now - 86400, now - 9 * 86400))


def seed_users(db) -> None:
    from syschecker_server import adminops
    far = int(time.time()) + 98 * 86400
    adminops.create_user(db, "admin", "eva", "beispiel-passwort", "operator", "eva@firma.lan")
    adminops.create_user(db, "admin", "praktikum", "beispiel-passwort", "viewer", "", (far - far % 86400 + 61200, "delete"))
    adminops.create_user(db, "admin", "dienstleister", "beispiel-passwort", "operator")
    adminops.set_user_enabled(db, "admin", "dienstleister", False)


def seed_pkgsearch(db, host_id: str) -> None:
    """Eine erledigte Suche in den Paketquellen, damit die Trefferseite etwas zeigt."""
    from syschecker_server import pkgsearch

    jid = pkgsearch.start(db, host_id, "htop", ADMIN)
    out = "\n".join([pkgsearch.HEAD + " manager=apt query=htop", "# 3 Pakete gefunden",
                     "htop\t3.3.0-4build1\tinteractive processes viewer",
                     "btop\t1.3.0-1\tModern and colorful command line resource monitor that shows usage and stats",
                     "pftop\t0.7-23\tCurses-based utility for real-time display of active states"])
    db.execute("UPDATE jobs SET status = 'running' WHERE id = ?", (jid,))
    db.finish_job(host_id, jid, "success", 0, out)


def seed_ipam(db) -> None:
    """Stand wie nach einem Abgleich mit NetBox – ohne echten Server, daher ohne automatischen Abgleich."""
    from syschecker_server import ipam

    db.set_setting("ipam_config", json.dumps(dict(ipam.DEFAULTS, enabled=True, provider="netbox",
                                                  url="https://netbox.firma.lan", token="demo", interval_minutes=1440)))
    ipam._last["run"] = time.time()

    def a(ip, name, description=""):
        return {"ip": ip, "name": name, "description": description, "mac": ""}
    nets = [
        {"id": "10", "prefix": "10.0.0.0/24", "name": "Server", "vlan": 10, "vlan_name": "srv", "gateway": "10.0.0.1",
         "site": "Rechenzentrum Berlin", "reserved": False, "vrf": None,
         "addresses": [a("10.0.0.1", "gw-srv", "Gateway"), a("10.0.0.2", "proxy01.firma.lan"),
                       a("10.0.0.11", "web01.firma.lan"), a("10.0.0.12", "web02.firma.lan"),
                       a("10.0.0.21", "db01.firma.lan"), a("10.0.0.25", "mx.firma.lan", "Mailserver"),
                       a("10.0.0.40", "backup01.firma.lan"), a("10.0.0.53", "dns01.firma.lan")]},
        {"id": "20", "prefix": "10.50.1.0/24", "name": "Arbeitsplätze", "vlan": 20, "vlan_name": "clients",
         "gateway": "10.50.1.1", "site": "Rechenzentrum Berlin", "reserved": False, "vrf": None,
         "addresses": [a("10.50.1.1", "gw-clients", "Gateway"), a("10.50.1.101", "lxws01"),
                       a("10.50.1.102", "lxws02"), a("10.50.1.103", "lxws03")]},
        {"id": "30", "prefix": "10.30.0.0/24", "name": "DMZ", "vlan": 30, "vlan_name": "dmz", "gateway": "10.30.0.1",
         "site": "Rechenzentrum Berlin", "reserved": True, "vrf": None, "addresses": [a("10.30.0.1", "gw-dmz")]},
        {"id": "11", "prefix": "2001:db8:10::/64", "name": "Server (IPv6)", "vlan": 10, "vlan_name": "srv",
         "gateway": "2001:db8:10::1", "site": "Rechenzentrum Berlin", "reserved": False, "vrf": None,
         "addresses": [a("2001:db8:10::1", "gw-srv", "Gateway"), a("2001:db8:10::11", "web01.firma.lan")]},
    ]
    for n in nets:
        n["family"] = 6 if ":" in n["prefix"] else 4
    db.set_setting("ipam_snapshot", json.dumps({"fetched_at": int(time.time()) - 300, "error": "",
                                                "provider": "netbox", "networks": nets}))


def seed_backup(app, web, db, pve) -> None:
    """Sicherungsziele (PBS, Restic auf einer Storage Box), Pläne (nachts, Snapshots, Wiederherstellungstest) und
    ein Lauf gegen die nachgebaute Proxmox-API."""
    from syschecker_server import backuptargets, vmpolicy, vms
    vms.sync_all(db, details=True)
    pw = {"encrypt": "on", "encrypt_pass": "demo-passphrase-1234", "encrypt_pass2": "demo-passphrase-1234"}
    web.post("/vm-backup-targets", data={"name": "PBS Berlin", "type": "pve", "storage": "pbs"})
    web.post("/vm-backup-targets", data={"name": "Storage Box (außer Haus)", "type": "restic", "via_storage": "stage-sb",
                                         "keep": "30", "restic_repo": "sftp://u123456@u123456.your-storagebox.de:23"
                                         "//home/restic", "restic_sftp_pass": "demo", "restic_known_host":
                                         "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIDemo", "bwlimit": "200",
                                         "upload_window": "22:00-06:00", **pw})
    t1, t2 = backuptargets.by_name(db, "PBS Berlin"), backuptargets.by_name(db, "Storage Box (außer Haus)")
    if not (t1 and t2):
        print("Sicherungsziele nicht angelegt – VM-Sicherung ohne Daten", file=sys.stderr)
        return
    days = ["1", "2", "3", "4", "5", "6", "7"]
    for form in ({"name": "Nachts sichern", "kind": "backup", "target": "all", "target1_id": t1["id"], "keep": "7",
                  "target2_id": t2["id"], "keep2": "30", "time": "01:30", "days": days, "enabled": "1"},
                 {"name": "Snapshots tagsüber", "kind": "snapshot", "target": "all", "keep": "4", "time": "12:00",
                  "days": ["1", "2", "3", "4", "5"], "enabled": "1"},
                 {"name": "Wiederherstellungstest", "kind": "restore_test", "target": "all", "time": "05:00",
                  "days": ["7"], "enabled": "1", "restore_count": "2"}):
        web.post("/vm-policies", data=form)
    # Ergebnisse wie nach einer Woche Betrieb: nächtliche Sicherungen auf dem PBS, Kopie auf der Storage Box,
    # Wiederherstellungstests am Sonntag; test-alt (ausgeschaltet) nur mit alter Sicherung
    now = int(time.time())
    night = now - (now - 3600) % 86400 + 1800 - 86400            # letzte Nacht ~01:30 UTC
    pve.backups = []
    plan = db.one("SELECT id FROM vm_policies WHERE name = 'Nachts sichern'")["id"]
    test_plan = db.one("SELECT id FROM vm_policies WHERE kind = 'restore_test'")["id"]
    cluster = db.one("SELECT id, name FROM proxmox_clusters")
    runs, tests = [], []
    for vmid, vm in sorted(pve.vms.items()):
        if vm.get("template"):
            continue
        size = (2 + vmid % 7) << 30
        days = range(9, 12) if vm.get("status") == "stopped" else range(0, 7)
        for d in days:
            ts = night - d * 86400 + vmid * 40
            stamp = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(ts))
            pve.backups.append({"volid": f"pbs:backup/vm/{vmid}/{stamp}", "vmid": vmid, "ctime": ts, "size": size,
                                "format": "pbs-vm", "content": "backup"})
            if vm.get("status") != "stopped":
                runs.append((plan, ts + 600, f"{cluster['name']}/{vmid} {vm['name']}", 1,
                             f"gesichert auf PBS Berlin, Kopie auf Storage Box (außer Haus) ({size >> 30} GB)"))
        if vm.get("status") != "stopped" and vmid % 3 != 2:
            ts = night - (now // 86400 % 7) * 86400 + 12600 + vmid * 90
            tests.append((cluster["id"], vmid, vm["name"], test_plan, ts, 1, f"pbs:backup/vm/{vmid}/latest",
                          ts - 12600, 140 + vmid % 60, "Test-VM gestartet, Gastagent antwortet – danach gelöscht"))
    with db.tx() as c:
        c.executemany("INSERT INTO vm_policy_runs(policy_id, ts, vm, ok, message) VALUES(?, ?, ?, ?, ?)", runs)
        c.executemany("INSERT INTO vm_restore_tests(cluster_id, vmid, name, policy_id, ts, ok, volid, backup_time, "
                      "duration, message) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?)", tests)
        c.execute("INSERT INTO backup_target_checks(target_id, ts, ok, message) VALUES(?, ?, 1, ?)",
                  (t2["id"], night + 7200, "restic check: keine Fehler gefunden"))
        c.execute("UPDATE vm_policies SET last_run = ?, last_result = ? WHERE id = ?",
                  (night + 2400, f"{len(pve.vms) - 1} VM(s) gesichert, 0 Fehler", plan))
    vms.sync_all(db, details=True)
    del vmpolicy


def make_app(tmp: Path, port: int):
    from syschecker_server.config import Settings
    from syschecker_server.main import create_app
    settings = Settings(db_path=str(tmp / "demo.db"), public_url="https://syschecker.firma.lan", admin_user=ADMIN,
                        admin_password=PASSWORD, enroll_token="enroll-demo", api_token="api-demo",
                        boot_dir=str(tmp / "boot"), background_tasks=False, offline_after=10 ** 6, require_https=False, secure_cookies=False)
    return create_app(settings)


SHOT_JS = r"""
const { chromium } = require('playwright');
(async () => {
  const [base, out, pagesJson, theme] = process.argv.slice(2);
  const pages = JSON.parse(pagesJson);
  const browser = await chromium.launch();
  const ctx = await browser.newContext({ viewport: { width: 1440, height: 900 }, deviceScaleFactor: 2,
                                         colorScheme: theme, locale: 'de-DE', timezoneId: 'Europe/Berlin' });
  const p = await ctx.newPage();
  await p.goto(base + '/login');
  await p.fill('input[name=username]', process.env.SC_USER);
  await p.fill('input[name=password]', process.env.SC_PASS);
  await Promise.all([p.waitForNavigation(), p.click('button[type=submit]')]);
  for (const [file, path] of pages) {
    await p.goto(base + path, { waitUntil: 'networkidle' });
    await p.addStyleTag({ content: '*, *::before, *::after { transition: none !important; animation: none !important; }' });
    await p.waitForTimeout(400);
    await p.screenshot({ path: `${out}/${file}.png` });
    console.log('  ' + file);
  }
  await browser.close();
})().catch(e => { console.error(e); process.exit(1); });
"""


def main() -> None:
    import syschecker_server
    version = getattr(syschecker_server, "__version__", "dev")
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--out", default=str(REPO / "docs" / "screenshots" / "aktuell"))
    ap.add_argument("--port", type=int, default=8777)
    ap.add_argument("--serve", action="store_true", help="nur Server mit Beispieldaten starten")
    ap.add_argument("--theme", choices=("both", "light", "dark"), default="both",
                    help="hell (Dateien wie 01-dashboard.png), dunkel (Unterordner dunkel/) oder beides")
    args = ap.parse_args()

    import uvicorn
    tmp = Path(tempfile.mkdtemp(prefix="syschecker-demo-"))
    app = make_app(tmp, args.port)
    ids = seed(app, tmp)
    base = f"http://127.0.0.1:{args.port}"
    if args.serve:
        print(f"syschecker {version} mit Beispieldaten: {base}  ({ADMIN} / {PASSWORD})", flush=True)
        # uvicorn löst SIGTERM nach dem Herunterfahren erneut aus – als SystemExit, damit finally aufräumt
        signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
        try:
            uvicorn.run(app, host="127.0.0.1", port=args.port, log_level="warning")
        finally:                                               # Beenden (Strg+C, SIGTERM): nichts liegen lassen
            if ids.get("pve"):
                ids["pve"].close()
            shutil.rmtree(tmp, ignore_errors=True)
        return
    server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=args.port, log_level="warning"))
    threading.Thread(target=server.run, daemon=True).start()
    for _ in range(100):
        if server.started:
            break
        time.sleep(0.1)
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    for old in list(out.glob("*.png")) + list(out.glob("dunkel/*.png")):
        old.unlink()                                           # alte Aufnahmen dieser Version ersetzen
    pages = [(f, p.format(**ids)) for f, p, _ in PAGES]
    script = tmp / "shots.js"
    script.write_text(SHOT_JS)
    print(f"Screenshots von syschecker {version} nach {out}:", flush=True)
    env = dict(os.environ, SC_USER=ADMIN, SC_PASS=PASSWORD,
               NODE_PATH=os.environ.get("NODE_PATH") or subprocess.run(["npm", "root", "-g"], capture_output=True,
                                                                       text=True).stdout.strip())
    try:
        themes = ("light", "dark") if args.theme == "both" else (args.theme,)
        for theme in themes:
            target = out / "dunkel" if theme == "dark" else out
            target.mkdir(parents=True, exist_ok=True)
            print(f"{'dunkles' if theme == 'dark' else 'helles'} Design:", flush=True)
            subprocess.run(["node", str(script), base, str(target), json.dumps(pages), theme], check=True, env=env)
            shrink(target)
        (out / "README.md").write_text(index(version, (out / "dunkel").is_dir() and any((out / "dunkel").glob("*.png"))))
    finally:
        server.should_exit = True
        if ids.get("pve"):
            ids["pve"].close()
        shutil.rmtree(tmp, ignore_errors=True)


def shrink(out: Path) -> None:
    """PNGs auf 256 Farben verkleinern (Oberfläche: kaum sichtbar, ~60 % kleiner) – nur mit Pillow."""
    try:
        from PIL import Image
    except ImportError:
        return
    for f in out.glob("*.png"):
        Image.open(f).convert("RGB").quantize(colors=256, method=Image.Quantize.MEDIANCUT,
                                              dither=Image.Dither.NONE).save(f, optimize=True)


def index(version: str, dark: bool) -> str:
    lines = [f"# Screenshots – syschecker {version}", "",
             f"Erzeugt mit `python3 tools/screenshots.py` am {time.strftime('%d.%m.%Y')} (1440 × 900, Retina"
             + ("; helles Design, dunkles im Unterordner [dunkel/](dunkel/01-dashboard.png)" if dark else "")
             + "). Alle Daten sind "
             "erfunden (Beispieldaten, nachgebaute Proxmox-API). Funktionen im Überblick: "
             "[../../funktionen.md](../../funktionen.md).", ""]
    for f, _, desc in PAGES:
        lines += [f"## {desc}", ""]
        if dark:
            lines += ["| hell | dunkel |", "|---|---|", f"| ![{desc}]({f}.png) | ![{desc} – dunkel](dunkel/{f}.png) |", ""]
        else:
            lines += [f"![{desc}]({f}.png)", ""]
    return "\n".join(lines)


if __name__ == "__main__":
    main()
