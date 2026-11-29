"""Aktionen auf einem Host (Web-UI und REST-API nutzen dieselbe Logik).

Jede Funktion prüft die Eingaben, legt den Job an und schreibt das Audit-Log. Fehler kommen als ActionError
(Unterklasse von ValueError) mit passendem HTTP-Status; die Web-UI zeigt die Meldung an, die API antwortet mit dem
Status.
"""

from __future__ import annotations

from . import hostplan
from .api import validate_job
from .cryptutil import sha512_crypt
from .db import Database, normalize_mac, now
from .plural import count as pl_count


class ActionError(ValueError):
    """Verständliche Fehlermeldung mit HTTP-Status für die API (400 Eingabe, 404, 409 Zustand, 502 Proxmox)."""

    def __init__(self, message: str, status: int = 400):
        super().__init__(message)
        self.status = status


def _note(db: Database, job_id: int, note: str) -> None:
    db.execute("UPDATE jobs SET note = ? WHERE id = ?", (note, job_id))


# --------------------------------------------------------------------------
# Konten, Diagnose, Zeit, DNS
# --------------------------------------------------------------------------

def ssh_password(db: Database, host: dict, mode, users: list, user: str) -> int:
    """SSH-Anmeldung per Passwort ein-/ausschalten (alle / keine / bestimmte Benutzer)."""
    params = validate_job("ssh_password", {"mode": mode, "users": users})
    job_id = db.create_job(host["id"], "ssh_password", params, created_by=user, immediate=True)
    db.audit(user, "host.ssh_password", f"{host['hostname']}: {params['mode']} {','.join(params['users'])}")
    return job_id


def diagnose(db: Database, host: dict, topic: str, unit: str, user: str) -> int:
    """Log/Status zu einem Thema vom Agent holen (nur lesende, fest vorgegebene Befehle)."""
    from .api import diag_topics_for
    params = validate_job("diagnose", {"topic": topic, "unit": unit})
    if params["topic"] not in diag_topics_for(host):
        raise ValueError(f"Diagnose „{params['topic']}“ gibt es für dieses Betriebssystem nicht")
    job_id = db.create_job(host["id"], "diagnose", params, created_by=user, immediate=True)
    db.audit(user, "host.diagnose", f"{host['hostname']}: {topic} {params.get('unit', '')}".strip())
    return job_id


def set_time(db: Database, host: dict, servers, timezone: str, user: str) -> int:
    params = validate_job("time_set", {"servers": servers, "timezone": timezone})
    job_id = db.create_job(host["id"], "time_set", params, created_by=user, immediate=True)
    db.audit(user, "host.time_set", f"{host['hostname']}: {' '.join(params['servers'])} {params.get('timezone', '')}")
    return job_id


def set_dns(db: Database, host: dict, dns, search, user: str) -> int:
    """DNS-Server ändern: im Soll-Zustand (Bauplan) speichern und das Netzwerk mit Rückabwicklung anwenden."""
    from . import changes
    dns_list, search_list = hostplan.normalize_dns(dns), hostplan.normalize_search(search)
    job_id, text = changes.dns_change(db, host, dns_list, search_list, user)
    if not job_id:
        raise ActionError("DNS nicht geändert: " + text, 409)
    db.audit(user, "host.dns", f"{host['hostname']}: {' '.join(dns_list) or 'DHCP'} {' '.join(search_list)}")
    return job_id


def set_root(db: Database, host: dict, ssh: str, password: str, lock: bool, keys, user: str) -> int:
    """root-Konto auf einem Host: Passwort setzen/sperren, SSH-Anmeldung als root."""
    if password and len(password) < 8:
        raise ActionError("root-Passwort: mindestens 8 Zeichen")
    mode = "set" if password else "lock" if lock else "keep"
    row = db.one("SELECT password FROM host_users WHERE host_id = ? AND name = 'root'", (host["id"],)) or {}
    if ssh == "password" and mode == "keep" and row.get("password") != "set":
        raise ActionError("root hat kein Passwort – erst eins setzen", 409)
    if isinstance(keys, str):
        keys = keys.splitlines()
    params = validate_job("root_set", {"password_mode": mode, "password_hash": sha512_crypt(password)
                                       if password else "", "ssh": ssh,
                                       "ssh_keys": [k for k in keys or [] if k.strip()]})
    job_id = db.create_job(host["id"], "root_set", params, created_by=user, immediate=True)
    db.audit(user, "host.root", f"{host['hostname']}: Passwort {mode}, SSH {ssh}")
    return job_id


# --------------------------------------------------------------------------
# Netzwerkkarten
# --------------------------------------------------------------------------

def add_nic(db: Database, host: dict, raw: dict, user: str) -> tuple[int, str]:
    """Netzwerkkarte nachträglich: bei Proxmox-VMs an die VM hängen, dann im System per Agent einrichten.
    -> (Job-ID, Hinweis)"""
    from . import proxmox, vms
    host_id = host["id"]
    vm = vms.vm_for_host(db, host_id)
    row = db.plan_for_host(host_id)
    nic = hostplan.normalize_nic(raw)
    if not vm and not nic["interface"]:
        raise hostplan.PlanError("Ohne Proxmox-VM: Name der Karte im System angeben (z. B. eth1)")
    note = ""
    if vm:
        nic["mac"] = proxmox.random_mac()
        try:
            name = vms.add_nic(db, vm, nic)
        except proxmox.ProxmoxError as e:
            raise ActionError(f"Proxmox: {e}", 502)
        note = f"{name} an VM {vm['vmid']} gehängt (MAC {nic['mac']}). "
    method = (row["plan"].get("method") if row else None) or ("proxmox" if vm else "agent")
    params = validate_job("nic_apply", {"mac": nic["mac"], "interface": nic["interface"],
                                        "network": hostplan.nic_network({"method": method}, nic)})
    job_id = db.create_job(host_id, "nic_apply", params, created_by=user, immediate=True)
    note += "Der Agent richtet die Karte im System ein."
    _note(db, job_id, note)
    if row:
        plan = row["plan"]
        plan["extra_nics"] = list(plan.get("extra_nics") or []) + [nic]
        db.save_plan(plan, user, row["id"])
    db.audit(user, "host.nic_add", f"{host['hostname']}: {nic['mac'] or nic['interface']}")
    return job_id, note


def remove_nic(db: Database, host: dict, mac: str, interface: str, user: str) -> tuple[int, str]:
    """Zusatzkarte im System entfernen (und bei Proxmox-VMs von der VM lösen). -> (Job-ID, Hinweis)"""
    from . import proxmox, vms
    host_id = host["id"]
    params = validate_job("nic_remove", {"mac": mac, "interface": interface})
    row = db.plan_for_host(host_id)
    if params["mac"] and row and params["mac"] == (row["plan"].get("mac") or "").lower():
        raise ActionError("Die Hauptkarte wird nicht entfernt", 409)
    job_id = db.create_job(host_id, "nic_remove", params, created_by=user, immediate=True)
    vm = vms.vm_for_host(db, host_id)
    note = "Konfiguration im System wird entfernt."
    if vm and params["mac"]:
        try:
            note += f" {vms.remove_nic(db, vm, params['mac'])} von VM {vm['vmid']} entfernt."
        except proxmox.ProxmoxError as e:
            note += f" Proxmox: {e}"
    _note(db, job_id, note)
    if row:
        plan = row["plan"]
        plan["extra_nics"] = [n for n in plan.get("extra_nics") or []
                              if not ((params["mac"] and n.get("mac") == params["mac"])
                                      or (params["interface"] and n.get("interface") == params["interface"]))]
        db.save_plan(plan, user, row["id"])
    db.audit(user, "host.nic_remove", f"{host['hostname']}: {params['mac'] or params['interface']}")
    return job_id, note


# --------------------------------------------------------------------------
# Fixes, Cron, Grundcheck
# --------------------------------------------------------------------------

def fix_draft(db: Database, host: dict, key: str, user: str) -> tuple[int, str, str]:
    """Fix vorbereiten: passenden Job als Entwurf anlegen. -> (Job-ID, Job-Typ, Beschreibung)"""
    from . import fixes
    from .api import check_job_for_host
    jtype, params, note = fixes.build(db, host, key)
    check_job_for_host(host, jtype)
    params = validate_job(jtype, params, db)
    job_id = db.create_job(host["id"], jtype, params, created_by=user, draft=True)
    _note(db, job_id, note)
    db.audit(user, "host.fix_draft", f"{host['hostname']}: {key} (Job #{job_id})")
    return job_id, jtype, note


CRON_ACTIONS = {"disable": "deaktivieren", "enable": "aktivieren", "schedule": "Zeitplan ändern",
                "command": "Befehl ändern"}


def cron_change(db: Database, host: dict, entry: dict, action: str, schedule: str, command: str, user: str) -> int:
    """Cron-Eintrag/systemd-Timer ändern (per Agent-Job)."""
    if action == "command" and not host.get("cron_edit"):
        raise ActionError("Befehle ändern ist auf diesem Host gesperrt (allow_cron_command_edit in agent.conf)", 409)
    params = validate_job("cron_set", {"id": entry["id"], "source": entry["source"], "action": action,
                                       "schedule": schedule, "command": command})
    job_id = db.create_job(host["id"], "cron_set", params, created_by=user, immediate=True)
    db.audit(user, "cron.set", f"{entry['source']}:{entry['line']} {action}")
    return job_id


def baseline_exception(db: Database, host: dict, check_id: str, reason: str, remove: bool, user: str) -> dict:
    """Ausnahme für einen Grundcheck-Punkt eintragen/aufheben. -> neue Bewertung des Hosts"""
    from . import baseline
    host_id = host["id"]
    if remove:
        db.execute("DELETE FROM baseline_exceptions WHERE host_id = ? AND check_id = ?", (host_id, check_id))
    else:
        if not reason.strip():
            raise ActionError("Für eine Ausnahme bitte eine Begründung angeben")
        db.execute("INSERT OR REPLACE INTO baseline_exceptions(host_id, check_id, reason, created_by, created_at) "
                   "VALUES(?, ?, ?, ?, ?)", (host_id, check_id, reason.strip()[:300], user, now()))
    result = baseline.evaluate(db, host)
    db.execute("UPDATE hosts SET baseline_score = ? WHERE id = ?", (result["score"], host_id))
    db.audit(user, "baseline.exception" + ("_remove" if remove else ""),
             f"{host['hostname']}: {check_id} {reason.strip()[:200]}")
    return result


# --------------------------------------------------------------------------
# Profile, Maschinen, Mindestversionen
# --------------------------------------------------------------------------

def profile_apply_time(db: Database, profile: dict, user: str) -> int:
    """NTP-Server und Zeitzone auf alle Hosts mit diesem Profil anwenden (Bauplan-NTP hat Vorrang).
    -> Anzahl Hosts"""
    name = profile["name"]
    n = 0
    for h in db.query("SELECT id FROM hosts WHERE profile = ?", (name,)):
        row = db.plan_for_host(h["id"])
        t = hostplan.desired_time(profile, row["plan"] if row else None)
        if t["servers"] or t["timezone"]:
            db.create_job(h["id"], "time_set", {k: v for k, v in t.items() if v}, created_by=user, immediate=True)
            n += 1
    db.audit(user, "profile.apply_time", f"{name}: {pl_count(n, 'Host|Hosts')}")
    return n


def profile_clear_password(db: Database, profile: dict, user: str) -> None:
    """Passwort des Hauptbenutzers aus dem Profil entfernen (Login nur noch per SSH-Key)."""
    profile["install"]["password_hash"] = ""
    db.save_profile(profile)
    db.audit(user, "profile.clear_password", profile["name"])


def save_machine(db: Database, mac: str, hostname: str, profile: str, notes: str) -> str:
    """PXE-Maschine anlegen/ändern. -> normalisierter Hostname"""
    from .provisioning import HOSTNAME_RE
    if not normalize_mac(mac):
        raise ActionError("Ungültige MAC-Adresse")
    hostname = hostname.strip().lower()
    if not HOSTNAME_RE.match(hostname):
        raise ActionError("Ungültiger Hostname (a-z, 0-9, -)")
    db.save_machine(mac, hostname, profile or None, notes.strip())
    return hostname


def min_version_upgrade(db: Database, rule_id: int, user: str) -> list[dict]:
    """Update-Jobs für alle Hosts unter einer Mindestversion (nur Hosts, die der Benutzer steuern darf)."""
    from . import minversions
    from .permissions import allowed_ids
    ids = allowed_ids(db, user)
    hits = [v for v in minversions.violations(db, rule_id=rule_id) if ids is None or v["host_id"] in ids]
    out = []
    for v in hits:
        job_id = db.create_job(v["host_id"], "upgrade", {"packages": [v["package"]]}, created_by=user)
        out.append({"job_id": job_id, "host_id": v["host_id"], "package": v["package"]})
    db.audit(user, "min_version.upgrade", f"Regel {rule_id}: {pl_count(len(hits), 'Host|Hosts')}")
    return out


# --------------------------------------------------------------------------
# Software-Kategorien
# --------------------------------------------------------------------------

def save_category(db: Database, name: str, patterns: str, description: str, sort_order: int, original: str,
                  user: str) -> str:
    from . import categories as cats
    name = name.strip()
    if not name or len(name) > 80:
        raise ActionError("Ungültiger Kategoriename")
    try:
        cats.parse_patterns(patterns)
    except Exception as e:  # noqa: BLE001 - ungültiges Muster melden
        raise ActionError(f"Ungültiges Muster: {e}")
    if original and original != name:
        db.execute("DELETE FROM categories WHERE name = ?", (original,))
    db.execute("INSERT INTO categories(name, description, patterns, sort_order) VALUES(?, ?, ?, ?) "
               "ON CONFLICT(name) DO UPDATE SET description = excluded.description, patterns = excluded.patterns, "
               "sort_order = excluded.sort_order", (name, description.strip(), patterns, sort_order))
    cats.recompute(db)
    db.audit(user, "category.save", name)
    return name


def delete_category(db: Database, name: str, user: str) -> None:
    db.execute("DELETE FROM categories WHERE name = ?", (name,))
    db.execute("DELETE FROM host_software WHERE category = ?", (name,))
    db.audit(user, "category.delete", name)
