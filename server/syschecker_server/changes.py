"""Änderungsaufträge: NTP/Zeitzone, DNS und Benutzer nachträglich auf einem oder vielen Hosts ändern.

Ein Auftrag legt je Host die passenden Agent-Jobs an (time_set, network_apply, user_ensure, ssh_password),
merkt sich, was wo passiert ist, und schreibt daraus ein Protokoll (Text/Markdown zum Herunterladen).
"""

from __future__ import annotations

import json
from datetime import datetime

from . import hostplan
from .db import JOB_TYPES, Database, now

ACTIONS = {"time": "Zeit/NTP", "dns": "DNS", "users": "Benutzer"}
JOB_STATES = {"pending": "wartet", "running": "läuft", "success": "erledigt", "failed": "fehlgeschlagen",
              "cancelled": "abgebrochen"}


def parse_actions(form, users: list[dict]) -> dict:
    """Formular -> geprüfte Aktionen. Wirft hostplan.PlanError mit verständlicher Meldung."""
    actions: dict = {}
    if form.get("do_time"):
        servers = hostplan.normalize_ntp(form.get("ntp_servers") or "")
        tz = str(form.get("timezone") or "").strip()
        if tz and not hostplan.TZ_RE.match(tz):
            raise hostplan.PlanError("Ungültige Zeitzone (z. B. Europe/Berlin)")
        if not servers and not tz:
            raise hostplan.PlanError("Zeit/NTP: NTP-Server oder Zeitzone angeben")
        actions["time"] = {"servers": servers, **({"timezone": tz} if tz else {})}
    if form.get("do_dns"):
        actions["dns"] = {"dns": hostplan.normalize_dns(form.get("dns") or ""),
                          "search": hostplan.normalize_search(form.get("search") or "")}
    if form.get("do_users"):
        if not users:
            raise hostplan.PlanError("Benutzer: mindestens einen Benutzer eintragen")
        actions["users"] = [hostplan.normalize_user(u) for u in users]
        names = [u["name"] for u in actions["users"]]
        if len(names) != len(set(names)):
            raise hostplan.PlanError("Benutzernamen müssen eindeutig sein")
    if not actions:
        raise hostplan.PlanError("Mindestens eine Änderung auswählen (Zeit/NTP, DNS oder Benutzer)")
    actions["save_desired"] = bool(form.get("save_desired"))
    return actions


def dns_change(db: Database, host: dict, dns: list[str], search: list[str], user: str) -> tuple[int | None, str]:
    """DNS im Soll-Zustand speichern und das Netzwerk mit Rückabwicklung anwenden. -> (job_id, Hinweis)"""
    row = db.plan_for_host(host["id"])
    if not row or not row["plan"].get("network"):
        return None, ("kein Soll-Zustand mit Netzwerk – auf der Host-Seite „Netzwerk festlegen“, dann erneut "
                      "versuchen")
    plan = row["plan"]
    cmp = hostplan.compare(db, host, db.get_profile(host.get("profile") or plan.get("profile") or ""), plan)
    off = [c["label"] for c in cmp["network"] if not c["ok"] and not c["label"].startswith("DNS")]
    if off:
        return None, (f"Soll-Zustand passt nicht zum Ist ({', '.join(off)}) – erst den Soll-Zustand korrigieren, "
                      "sonst würde das Netzwerk umgestellt")
    plan["network"] = hostplan.normalize_network(dict(plan["network"], dns=dns, search=search))
    db.save_plan(plan, user, row["id"])
    job_id = db.create_job(host["id"], "network_apply", {"network": hostplan.agent_network(plan)}, created_by=user,
                           immediate=True)
    return job_id, "im Soll-Zustand gespeichert; bei Verbindungsverlust automatische Rückabwicklung nach 90 s"


def start(db: Database, title: str, note: str, actions: dict, hosts: list[dict], user: str) -> int:
    cid = int(db.execute("INSERT INTO changes(title, note, actions_json, created_by, created_at) VALUES(?, ?, ?, ?, ?)",
                         (title, note, json.dumps(_public(actions)), user, now())).lastrowid)
    for h in hosts:
        host = db.get_host(h["id"]) or h
        row = db.plan_for_host(host["id"])
        plan = row["plan"] if row else None
        plan_changed = False

        def item(action: str, job_id: int | None, text: str = "", skipped: bool = False) -> None:
            db.execute("INSERT INTO change_items(change_id, host_id, hostname, action, job_id, note, skipped) "
                       "VALUES(?, ?, ?, ?, ?, ?, ?)", (cid, host["id"], host["hostname"], action, job_id, text,
                                                       1 if skipped else 0))

        if "time" in actions:
            job = db.create_job(host["id"], "time_set", actions["time"], created_by=user, immediate=True)
            text = ""
            if actions["save_desired"] and plan is not None and actions["time"]["servers"]:
                plan["ntp_servers"] = actions["time"]["servers"]
                plan_changed, text = True, "NTP-Server im Soll-Zustand gespeichert"
            item("time", job, text)
        if "dns" in actions:
            if plan_changed:                       # Zeit-Änderung zuerst sichern, dns_change lädt den Plan neu
                db.save_plan(plan, user, row["id"])
                plan_changed = False
            job, text = dns_change(db, host, actions["dns"]["dns"], actions["dns"]["search"], user)
            item("dns", job, text, skipped=job is None)
            row = db.plan_for_host(host["id"])
            plan = row["plan"] if row else None
        if "users" in actions:
            for u in actions["users"]:
                item("users", db.create_job(host["id"], "user_ensure", u, created_by=user, immediate=True),
                     f"Benutzer {u['name']}")
            pw_users = [u["name"] for u in actions["users"] if u.get("ssh_password")]
            if pw_users:
                # bisher freigeschaltete Benutzer aus dem Soll-Zustand behalten (der Job ersetzt die Liste)
                keep = hostplan.ssh_password_users(db.get_profile(host.get("profile") or ""), plan)
                users = list(dict.fromkeys(keep + pw_users))
                item("users", db.create_job(host["id"], "ssh_password", {"mode": "users", "users": users},
                                            created_by=user, immediate=True),
                     "SSH mit Passwort für " + ", ".join(users))
            if actions["save_desired"] and plan is not None:
                merged = {u["name"]: u for u in plan.get("users") or []}
                merged.update({u["name"]: u for u in actions["users"]})
                plan["users"] = list(merged.values())
                plan_changed = True
                item("users", None, "Benutzer im Soll-Zustand gespeichert")
        if plan_changed:
            db.save_plan(plan, user, row["id"])
        if actions["save_desired"] and plan is None and ("time" in actions or "users" in actions):
            item("note", None, "kein Soll-Zustand für diesen Host – nur ausgeführt, nicht gespeichert")
    return cid


def _public(actions: dict) -> dict:
    """Für Anzeige/Protokoll: ohne Passwort-Hashes."""
    out = {k: v for k, v in actions.items() if k != "users"}
    if "users" in actions:
        out["users"] = [{"name": u["name"], "sudo": u["sudo"], "groups": u["groups"], "shell": u["shell"],
                         "ssh_keys": len(u["ssh_keys"]), "password": bool(u["password_hash"]),
                         "ssh_password": u.get("ssh_password", False)} for u in actions["users"]]
    return out


def list_changes(db: Database, limit: int = 200) -> list[dict]:
    rows = db.query("SELECT * FROM changes ORDER BY id DESC LIMIT ?", (limit,))
    for r in rows:
        r.update(_counts(db, r["id"]))
        r["actions"] = json.loads(r["actions_json"] or "{}")
    return rows


def _counts(db: Database, cid: int) -> dict:
    stats = {r["status"]: r["n"] for r in db.query(
        "SELECT CASE WHEN i.skipped THEN 'skipped' ELSE j.status END AS status, COUNT(*) AS n FROM change_items i "
        "LEFT JOIN jobs j ON j.id = i.job_id WHERE i.change_id = ? AND (i.job_id IS NOT NULL OR i.skipped = 1) "
        "GROUP BY 1", (cid,))}
    hosts = db.one("SELECT COUNT(DISTINCT host_id) AS n FROM change_items WHERE change_id = ?", (cid,))["n"]
    open_ = stats.get("pending", 0) + stats.get("running", 0)
    bad = stats.get("failed", 0) + stats.get("cancelled", 0) + stats.get("skipped", 0)
    return {"hosts": hosts, "ok": stats.get("success", 0), "open": open_, "bad": bad,
            "state": "läuft" if open_ else ("mit Fehlern" if bad else "erledigt")}


def get(db: Database, cid: int) -> dict | None:
    c = db.one("SELECT * FROM changes WHERE id = ?", (cid,))
    if not c:
        return None
    c["actions"] = json.loads(c["actions_json"] or "{}")
    c.update(_counts(db, cid))
    items = db.query("SELECT i.*, j.type AS job_type, j.status AS job_status, j.output AS job_output, "
                     "j.finished_at AS job_finished FROM change_items i LEFT JOIN jobs j ON j.id = i.job_id "
                     "WHERE i.change_id = ? ORDER BY i.hostname, i.id", (cid,))
    by_host: dict[str, dict] = {}
    for i in items:
        h = by_host.setdefault(i["host_id"], {"host_id": i["host_id"], "hostname": i["hostname"], "items": []})
        h["items"].append(i)
    c["hosts_detail"] = list(by_host.values())
    return c


def _ts(ts) -> str:
    return datetime.fromtimestamp(ts).strftime("%d.%m.%Y %H:%M") if ts else "–"


def describe(actions: dict) -> list[str]:
    lines = []
    t = actions.get("time")
    if t:
        lines.append("Zeit/NTP: " + (", ".join(t.get("servers") or []) or "NTP-Server unverändert")
                     + (f", Zeitzone {t['timezone']}" if t.get("timezone") else ""))
    d = actions.get("dns")
    if d:
        lines.append("DNS: " + (", ".join(d.get("dns") or []) or "vom DHCP")
                     + (f", Suchdomänen {', '.join(d['search'])}" if d.get("search") else ""))
    for u in actions.get("users") or []:
        extras = [x for x in ("sudo" if u.get("sudo") else "", f"{u['ssh_keys']} SSH-Key(s)" if u.get("ssh_keys")
                              else "", "Passwort gesetzt" if u.get("password") else "",
                              "SSH mit Passwort" if u.get("ssh_password") else "",
                              ("Gruppen " + ", ".join(u["groups"])) if u.get("groups") else "") if x]
        lines.append(f"Benutzer {u['name']}" + (f" ({', '.join(extras)})" if extras else ""))
    if actions.get("save_desired"):
        lines.append("Zusätzlich im Soll-Zustand der Hosts gespeichert")
    return lines


def report(c: dict) -> str:
    """Protokoll als Markdown-Text."""
    out = [f"# Änderung #{c['id']}: {c['title']}", "",
           f"- Angelegt: {_ts(c['created_at'])} von {c['created_by'] or '?'}",
           f"- Hosts: {c['hosts']} · erledigt: {c['ok']} · offen: {c['open']} · Fehler/übersprungen: {c['bad']}",
           f"- Status: {c['state']}"]
    if c.get("note"):
        out += ["", "## Anlass", "", c["note"]]
    out += ["", "## Was geändert wird", ""] + [f"- {line}" for line in describe(c["actions"])]
    out += ["", "## Ergebnis je Host"]
    for h in c["hosts_detail"]:
        out += ["", f"### {h['hostname']}", ""]
        for i in h["items"]:
            label = ACTIONS.get(i["action"], "Hinweis")
            if i["skipped"]:
                out.append(f"- {label}: **übersprungen** – {i['note']}")
            elif i["job_id"]:
                state = JOB_STATES.get(i["job_status"], i["job_status"] or "?")
                out.append(f"- {label}: {JOB_TYPES.get(i['job_type'], i['job_type'])} (Job #{i['job_id']}) – "
                           f"**{state}**{' am ' + _ts(i['job_finished']) if i['job_finished'] else ''}"
                           + (f" · {i['note']}" if i["note"] else ""))
                tail = (i["job_output"] or "").strip().splitlines()[-6:]
                if tail and i["job_status"] in ("success", "failed"):
                    out += ["", "  ```", *[f"  {line}" for line in tail], "  ```"]
            else:
                out.append(f"- {label}: {i['note']}")
    return "\n".join(out) + "\n"
