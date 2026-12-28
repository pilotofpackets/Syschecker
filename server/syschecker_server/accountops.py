"""Benutzerkonten auf den Maschinen: Stand (gesperrt oder nicht) und die Knöpfe Sperren, Entsperren, Löschen.

Ob ein Konto gesperrt ist, meldet der Agent ab 0.11.38 (``host_users.disabled``: Ablaufdatum erreicht). Ein gesperrtes
*Passwort* allein heißt das nicht – bei Cloud-Images ist es der Normalfall, die Anmeldung läuft dann per SSH-Schlüssel.
Bei älteren Agents und bis zur nächsten Meldung nach einem Job gilt, was der letzte erfolgreiche Job getan hat.
"""

from __future__ import annotations

import json

from .db import Database

OPS = {"lock": "sperren", "unlock": "entsperren", "delete": "löschen"}
BUSY = {"lock": "wird gesperrt", "unlock": "wird entsperrt", "delete": "wird gelöscht", "edit": "wird geändert"}


def _op(job: dict) -> str:
    p = json.loads(job["params_json"] or "{}")
    if job["type"] == "user_remove":
        return "lock" if p.get("mode") == "lock" else "delete"
    changes = p.get("ssh_keys") or p.get("groups") or p.get("keys_remove") or p.get("shell") or \
        p.get("sudo") is not None or (p.get("password_mode") or "keep") != "keep"
    return "edit" if changes else "unlock"


def annotate(db: Database, rows: list[dict]) -> list[dict]:
    """Ergänzt je Konto (host_id, name, disabled): locked, gone (gelöscht, noch nicht neu gemeldet), busy, busy_job."""
    ids = list({r["host_id"] for r in rows})
    last: dict[tuple, dict] = {}
    reported: dict[str, int] = {}
    if ids:
        marks = ",".join("?" * len(ids))
        for j in db.query(f"SELECT id, host_id, type, status, params_json, finished_at FROM jobs WHERE host_id IN ({marks}) "
                          "AND type IN ('user_remove', 'user_edit') AND status IN ('pending', 'running', 'success') "
                          "ORDER BY id", tuple(ids)):
            key = (j["host_id"], json.loads(j["params_json"] or "{}").get("name"))
            last.setdefault(key, {})["done" if j["status"] == "success" else "open"] = j
        reported = {h["id"]: h["last_report"] or 0 for h in
                    db.query(f"SELECT id, last_report FROM hosts WHERE id IN ({marks})", tuple(ids))}
    for r in rows:
        jobs = last.get((r["host_id"], r["name"]), {})
        done, open_ = jobs.get("done"), jobs.get("open")
        r["locked"], r["gone"] = bool(r.get("disabled")), False
        if done and (r.get("disabled") is None or (done["finished_at"] or 0) >= reported.get(r["host_id"], 0)):
            r["locked"] = _op(done) == "lock"
        if done and _op(done) == "delete" and (done["finished_at"] or 0) >= reported.get(r["host_id"], 0):
            r["gone"] = True
        r["busy"], r["busy_job"] = (BUSY[_op(open_)], open_["id"]) if open_ else ("", None)
    return rows


def _ssh_jobs(db: Database, host_id: str) -> list[dict]:
    """Aufträge „SSH-Anmeldung mit Passwort“, neuester zuerst – abgebrochene und gescheiterte zählen nicht."""
    rows = db.query("SELECT id, params_json FROM jobs WHERE host_id = ? AND type = 'ssh_password' AND status NOT IN "
                    "('cancelled', 'failed') ORDER BY id DESC LIMIT 50", (host_id,))
    return [dict(json.loads(r["params_json"] or "{}"), id=r["id"]) for r in rows]


def _desired_ssh(db: Database, host_id: str) -> list[str]:
    from . import hostplan
    host, row = db.get_host(host_id) or {}, db.plan_for_host(host_id)
    return hostplan.ssh_password_users(db.get_profile(host.get("profile") or ""), row["plan"] if row else None)


def lost_ssh(db: Database, host_id: str) -> list[str]:
    """Benutzer, denen das *Sperren* die SSH-Anmeldung mit Passwort genommen hat (Versionen bis 0.17.2) und die sie
    seitdem nicht zurückbekommen haben. Hat danach jemand die Freigaben von Hand gesetzt, gilt dessen Auswahl."""
    lost: list[str] = []
    jobs = _ssh_jobs(db, host_id)
    for i, job in enumerate(jobs):
        change = db.one("SELECT c.actions_json FROM change_items i JOIN changes c ON c.id = i.change_id "
                        "WHERE i.job_id = ? AND i.host_id = ?", (job["id"], host_id))
        locked = {u.get("name") for u in json.loads(change["actions_json"] or "{}").get("users") or []
                  if u.get("action") == "lock"} if change else set()
        if not locked:
            break
        before = jobs[i + 1].get("users") or [] if i + 1 < len(jobs) else _desired_ssh(db, host_id)
        lost += [n for n in before if n in locked and n not in (job.get("users") or []) and n not in lost]
    if not lost or jobs[0].get("mode") == "all":
        return []
    there = {r["name"] for r in db.query("SELECT name FROM host_users WHERE host_id = ?", (host_id,))}
    return [n for n in lost if n in there and n not in (jobs[0].get("users") or [])]


def ssh_password_allowed(db: Database, host: dict, name: str) -> bool | None:
    """Darf sich der Benutzer per SSH mit Passwort anmelden? None = nicht bekannt."""
    jobs = _ssh_jobs(db, host["id"])
    if jobs and (jobs[0].get("mode") == "all" or name in (jobs[0].get("users") or [])):
        return True
    general = (((host.get("facts") or {}).get("hardening") or {}).get("sshd") or {}).get("passwordauthentication")
    return {"yes": True, "no": False}.get(general)


def elsewhere(db: Database, username: str, host_id: str, names: list[str]) -> dict[str, list[dict]]:
    """Wo gibt es dieselben Konten noch? Nur Linux-Maschinen, die der Benutzer steuern darf; nie Proxmox-Nodes."""
    from .permissions import allowed_hosts
    if not names:
        return {}
    hosts = {h["id"]: h for h in allowed_hosts(db, username, db.list_hosts())
             if not h.get("pve_node") and h.get("os_id") not in ("windows", "macos", "ios", "ipados") and h["id"] != host_id}
    rows = [r for r in db.query(f"SELECT host_id, name, disabled FROM host_users WHERE system = 0 AND name IN "
                                f"({','.join('?' * len(names))})", tuple(names)) if r["host_id"] in hosts]
    out: dict[str, list[dict]] = {}
    for r in annotate(db, rows):
        if not r["gone"]:
            out.setdefault(r["name"], []).append(dict(r, hostname=hosts[r["host_id"]]["hostname"]))
    return {n: sorted(v, key=lambda r: r["hostname"].lower()) for n, v in out.items()}


def run(db: Database, username: str, host: dict, name: str, op: str, more: list[str], remove_home: bool = False) -> list[str]:
    """Aktion auf ``host`` und den angehakten weiteren Maschinen starten (als Änderung mit Protokoll). -> Maschinennamen"""
    from . import changes
    if op not in OPS:
        raise ValueError("Unbekannte Benutzer-Aktion")
    if host.get("pve_node"):
        raise ValueError("Proxmox-Node: syschecker ändert dort keine Konten")
    own = annotate(db, db.query("SELECT host_id, name, disabled FROM host_users WHERE host_id = ? AND name = ? "
                                "AND system = 0 AND uid != 0", (host["id"], name)))
    if not own:
        raise ValueError(f"Benutzer {name} gibt es auf {host['hostname']} nicht")
    others = {r["host_id"]: r for r in elsewhere(db, username, host["id"], [name]).get(name, [])}
    hosts = [host] + [{"id": i, "hostname": others[i]["hostname"]} for i in dict.fromkeys(more) if i in others]
    action = "delete_home" if op == "delete" and remove_home else op
    # Löschen: steht das Konto im Soll-Zustand einer der Maschinen, dort mit austragen – sonst käme es als „fehlt“ wieder
    planned = op == "delete" and any(name in {u.get("name") for u in (row["plan"].get("users") or [])}
                                     for h in hosts if (row := db.plan_for_host(h["id"])))
    actions = changes.parse_actions({"do_users": "1", **({"save_desired": "1"} if planned else {})},
                                    [{"name": name, "action": action}])
    changes.start(db, f"Benutzer {name} {OPS[op]}", "", actions, hosts, username)
    return [h["hostname"] for h in hosts]
