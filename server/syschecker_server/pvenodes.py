"""Sicherungsziele auf Proxmox-Nodes mit syschecker-Agent einrichten – statt den Befehl zu kopieren.

Proxmox-Nodes sind geschützt (db.PVE_SAFE_JOBS): Der Auftrag „pve_backup_setup“ entsteht nur, wenn ein Admin ihn
ausdrücklich auslöst (Knopf „Auf den Nodes einrichten“), nie über Zeitpläne, Rollouts oder Massenaktionen. Er
installiert höchstens rclone/restic/borgbackup (nie Updates), legt die Zwischenablage an, schreibt Konfiguration und
Upload-Hook und prüft die Verbindung – dasselbe wie der Befehl zum Kopieren, aber ausgeführt vom signierten Agent.

Im Job steht nur „Ziel #ID einrichten“. Die Zugangsdaten setzt der Server erst bei der Übergabe an den Agent ein
(``expand``) – so tauchen sie nie in der Job-Liste, im Job-Protokoll oder in der API auf.
"""

from __future__ import annotations

import hashlib
import json

from . import backuptargets
from .backuptargets import HOOK_SCRIPT, RCLONE_CONF
from .db import Database, now

MIN_AGENT = "0.11.37"          # bringt den Upload-Hook mit, der die Zwischenablage nach jeder Sicherung leert und vorher
                               # den Platz am Ziel prüft; ältere schreiben einen alten Hook
HOOK_SHA = hashlib.sha256(HOOK_SCRIPT.encode()).hexdigest()[:12]


def nodes(db: Database) -> list[dict]:
    """Proxmox-Nodes mit syschecker-Agent."""
    return db.query("SELECT id, hostname, agent_version, last_seen FROM hosts WHERE pve_node = 1 "
                    "ORDER BY hostname")


def params(t: dict, action: str = "install") -> dict:
    """Daten für den Agent (mit Zugangsdaten – nur bei der Übergabe an den Agent verwenden)."""
    c, typ = t["cfg"], t["type"]
    storage = c["via_storage"]
    p: dict = {"action": action, "name": t["name"], "storage": storage, "keep": int(c.get("keep") or 7),
               "check_days": int(c.get("check_days") or 7), "bwlimit": backuptargets.bw_kib(t), "files": {},
               "hook_sha": HOOK_SHA, "keep_local": bool(t.get("keep_local"))}
    rn = backuptargets.remote_name(t)
    if action == "remove":
        p["rclone"] = {"name": rn}
        return p
    if typ in ("borg", "restic"):
        borg = typ == "borg"
        pw = not borg and backuptargets.restic_password_mode(c)
        p["mode"] = typ
        p["raw"] = bool(c.get("raw"))          # VM-Platten als Rohabbilder sichern (RAW=1 im Hook)
        p["packages"] = ["borgbackup"] if borg else ["restic"] + (["rclone"] if pw else [])
        p["repo"] = backuptargets.repo(t)
        key = c.get("borg_key" if borg else "restic_key") or ""
        if pw:
            user, host, port, path = backuptargets.sftp_parts(c["restic_repo"])
            p["repo"] = f"rclone:{rn}:{path}"
            p["rclone"] = {"name": rn, "backend": "sftp", "obscure": True,
                           "options": {"host": host, "port": str(port), "user": user, "pass": c["restic_sftp_pass"]}}
            p["files"]["known_hosts"] = backuptargets._known_file(host if port == 22 else f"[{host}]:{port}",
                                                                  c["restic_known_host"])
        elif key:
            if borg:
                known = backuptargets._known_file(backuptargets._known_host_name(c, "borg"), c["borg_known_host"])
            else:
                h, port = backuptargets.ssh_target("restic", c)
                known = backuptargets._known_file(h if port == 22 else f"[{h}]:{port}", c["restic_known_host"])
            p["files"].update({"key": key, "known_hosts": known})
        if c.get("encrypt_pass"):
            p["files"]["pass"] = c["encrypt_pass"]
        env = [x for x in (c.get("restic_env") or "").split("\n") if x.strip()] if not borg else []
        if pw:
            env.append(f"RCLONE_CONFIG={RCLONE_CONF}")
        if env:
            p["files"]["env"] = "\n".join(env)
        return p
    p["mode"] = "rclone"
    p["packages"] = ["rclone"]
    p["remote"] = backuptargets.remote_path(t)
    if typ == "s3":
        opts = {"provider": "Other" if c["s3_endpoint"] else "AWS", "env_auth": "false",
                "access_key_id": c["s3_access_key"], "secret_access_key": c["s3_secret_key"],
                "region": c["s3_region"], "no_check_bucket": "true"}
        if c["s3_endpoint"]:
            opts["endpoint"] = c["s3_endpoint"]
        p["rclone"] = {"name": rn, "backend": "s3", "options": opts}
    elif typ == "sftp":
        p["rclone"] = {"name": rn, "backend": "sftp",
                       "options": {"host": c["sftp_host"], "port": str(c["sftp_port"]), "user": c["sftp_user"]}}
        p["files"].update({"key": c["sftp_key"], "known_hosts": backuptargets._known_file(
            backuptargets._known_host_name(c), c["sftp_known_host"])})
    elif typ == "rclone":
        p["rclone"] = {"name": rn, "raw": c["rclone_config"]}
    else:
        p["rclone"] = {"name": rn, "backend": "ftp", "obscure": True,
                       "options": {"host": c["ftp_host"], "port": str(c["ftp_port"]), "user": c["ftp_user"],
                                   "pass": c["ftp_pass"], "explicit_tls": "true" if c["ftp_tls"] else "false"}}
    if c.get("encrypt_pass"):
        p["files"]["pass"] = c["encrypt_pass"]
    return p


def fingerprint(t: dict) -> str:
    """Kennung des Stands (Ziel-Einstellungen + Upload-Hook): ändert sie sich, ist ein Node „veraltet“."""
    return hashlib.sha256(json.dumps(params(t), sort_keys=True).encode()).hexdigest()[:16]


def apply(db: Database, t: dict, user: str, host_ids: list[str] | None = None, action: str = "install") -> list[int]:
    """Auftrag an die Proxmox-Nodes (alle oder die gewählten). Ausdrücklich vom Admin ausgelöst."""
    if t["type"] not in backuptargets.REMOTE:
        raise ValueError("Nur externe Ziele werden auf den Nodes eingerichtet")
    targets = [n for n in nodes(db) if host_ids is None or n["id"] in host_ids]
    if not targets:
        raise ValueError("Kein Proxmox-Node mit syschecker-Agent – Befehl unten von Hand ausführen")
    fp = fingerprint(t) if action == "install" else ""
    ids = []
    for n in targets:
        jid = db.create_job(n["id"], "pve_backup_setup", {"target_id": t["id"], "action": action,
                                                         "storage": t["cfg"].get("via_storage", ""),
                                                         "rclone_name": backuptargets.remote_name(t),
                                                         "min_agent": MIN_AGENT if action == "install" else "0.11.31"},
                            created_by=user, immediate=True, explicit=True)
        db.execute("INSERT INTO pve_target_nodes(target_id, host_id, job_id, fingerprint, action, created_at) "
                   "VALUES(?, ?, ?, ?, ?, ?) ON CONFLICT(target_id, host_id) DO UPDATE SET job_id = excluded.job_id, "
                   "fingerprint = excluded.fingerprint, action = excluded.action, created_at = excluded.created_at",
                   (t["id"], n["id"], jid, fp, action, now()))
        ids.append(jid)
    db.audit(user, "vm_target.node_setup", f"{t['name']}: {action} auf {', '.join(n['hostname'] for n in targets)}")
    return ids


def expand(db: Database, job: dict) -> dict:
    """Bei der Übergabe an den Agent: Ziel-ID -> vollständige Daten. Gibt es das Ziel nicht mehr, nur entfernen."""
    if job.get("type") != "pve_backup_setup":
        return job
    p = job.get("params") or {}
    t = backuptargets.get(db, p.get("target_id"))
    if not t:                        # Ziel inzwischen gelöscht: nur noch entfernen
        return dict(job, params={"action": "remove", "storage": p.get("storage") or "none",
                                 "rclone": {"name": p.get("rclone_name") or ""}, "min_agent": p.get("min_agent")})
    full = params(t, p.get("action") or "install")
    full["min_agent"] = p.get("min_agent")
    return dict(job, params=full)


def installed_on(db: Database, target_id: int) -> list[str]:
    """Hosts, auf denen das Ziel per Agent eingerichtet wurde (zum Entfernen beim Löschen)."""
    return [r["host_id"] for r in db.query("SELECT host_id FROM pve_target_nodes WHERE target_id = ? AND "
                                            "action = 'install'", (target_id,))]


def status(db: Database, t: dict) -> list[dict]:
    """Stand je Proxmox-Node: ok, läuft, Fehler, veraltet, noch nicht eingerichtet."""
    fp = fingerprint(t) if t["type"] in backuptargets.REMOTE else ""
    rows = {r["host_id"]: r for r in db.query("SELECT * FROM pve_target_nodes WHERE target_id = ?", (t["id"],))}
    out = []
    for n in nodes(db):
        r = rows.get(n["id"])
        job = db.get_job(r["job_id"]) if r else None
        st = {"host_id": n["id"], "hostname": n["hostname"], "agent_version": n["agent_version"],
              "job_id": job["id"] if job else None, "at": (job or {}).get("finished_at") or (job or {}).get("created_at"),
              "state": "never", "message": ""}
        if job:
            if job["status"] in ("pending", "running", "draft"):
                st["state"] = "running"
            elif job["status"] == "success":
                st["state"] = "ok" if (r["action"] == "install" and r["fingerprint"] == fp) else \
                    "removed" if r["action"] == "remove" else "outdated"
            else:
                st["state"] = "failed"
                lines = [x for x in (job.get("output") or "").splitlines() if x.strip()]
                st["message"] = (lines[-1] if lines else job["status"])[:300]
        out.append(st)
    return out
