"""Teams: Verantwortliche für Hosts – Empfänger für gezielte Meldungen.

Ein Host gehört einem Team direkt (Host-Seite), über eine Hostgruppe mit Team (z. B. „Reverse-Proxys“ →
Team Netzwerk) oder über eine Regel der automatischen Zuordnung (teamrules.py, z. B. alle Clients → IT-Support). Meldungen zu einem Host gehen
zusätzlich an das Team – oder, je nach Einstellung, nur an das Team. VMs ohne Agent bekommen ihr Team direkt an der VM.

Empfänger eines Teams:
- **Mitglieder**: syschecker-Benutzer; ihre E-Mail-Adresse wird beim Versand nachgeschlagen (geänderte Adresse
  zieht mit, deaktivierte Benutzer und Benutzer ohne Adresse bekommen nichts),
- **weitere E-Mail-Adressen** ohne Konto (Verteiler, Gruppenpostfach, Rufbereitschaft),
- **Webhooks** in eigene Kanäle: Slack, Microsoft Teams oder JSON-Webhook.

Der **Ansprechpartner** eines Teams gilt für alle seine Hosts, bei denen kein eigener eingetragen ist. Er wird beim
Anzeigen ermittelt (``contact_of``) und nicht in den Host kopiert – ein Wechsel am Team gilt damit sofort überall.
"""

from __future__ import annotations

import json
import re

from .db import Database, now

EMAIL_RE = re.compile(r"^[^@\s,;]+@[^@\s,;]+\.[^@\s,;]+$")
ROUTE_MODES = {"both": "an alle Empfänger und zusätzlich an das zuständige Team",
               "team": "nur an das zuständige Team (Hosts ohne Team: an alle)"}


WEBHOOK_TYPES = {"slack": "Slack", "teams": "Microsoft Teams", "webhook": "Webhook (JSON)"}


def _items(value) -> list[str]:
    """Liste aus Formularfeldern (mehrere gleichnamige Felder) oder Text (Komma, Semikolon, Zeile)."""
    values = value if isinstance(value, list) else [value]
    out = []
    for v in values:
        out += [e.strip() for e in re.split(r"[\s,;]+", str(v or "")) if e.strip()]
    return list(dict.fromkeys(out))


def clean(form: dict, known_users: set | None = None) -> dict:
    """Eingaben prüfen. form: name, description, contact (None = unverändert), emails (Liste oder Text), member_users (Liste),
    webhook_type/webhook_url (Listen, paarweise) oder webhooks [{type, url}]; slack_webhook (alt) wird übernommen."""
    name = str(form.get("name") or "").strip()
    if not 1 <= len(name) <= 60:
        raise ValueError("Name 1–60 Zeichen")
    emails = _items(form.get("emails"))
    bad = [e for e in emails if not EMAIL_RE.match(e)]
    if bad:
        raise ValueError(f"Ungültige E-Mail-Adresse: {bad[0]}")
    members = _items(form.get("member_users"))
    if known_users is not None:
        unknown = [u for u in members if u not in known_users]
        if unknown:
            raise ValueError(f"Benutzer gibt es nicht: {', '.join(unknown)}")
    hooks = [dict(h) for h in form.get("webhooks") or []]
    types, urls = form.get("webhook_type") or [], form.get("webhook_url") or []
    if isinstance(types, str):
        types, urls = [types], [urls]
    hooks += [{"type": t, "url": u} for t, u in zip(types, urls)]
    if str(form.get("slack_webhook") or "").strip():
        hooks.insert(0, {"type": "slack", "url": str(form["slack_webhook"])})
    out_hooks = []
    for h in hooks:
        url, kind = str(h.get("url") or "").strip(), str(h.get("type") or "slack")
        if not url:
            continue
        if kind not in WEBHOOK_TYPES:
            raise ValueError(f"Webhook-Art „{kind}“ unbekannt ({', '.join(WEBHOOK_TYPES)})")
        if not url.startswith("https://"):
            raise ValueError(f"{WEBHOOK_TYPES[kind]}-Webhook muss mit https:// beginnen")
        if {"type": kind, "url": url} not in out_hooks:
            out_hooks.append({"type": kind, "url": url})
    contact = form.get("contact")
    return {"name": name, "emails": ",".join(emails), "member_users": ",".join(members), "webhooks": out_hooks,
            "contact": None if contact is None else str(contact).strip()[:200],
            "description": str(form.get("description") or "").strip()[:300]}


def webhooks(team: dict) -> list[dict]:
    """Webhooks eines Teams (inkl. des alten Felds slack_webhook)."""
    try:
        hooks = json.loads(team.get("webhooks_json") or "[]")
    except ValueError:
        hooks = []
    legacy = (team.get("slack_webhook") or "").strip()
    if legacy and not any(h.get("url") == legacy for h in hooks):
        hooks.insert(0, {"type": "slack", "url": legacy})
    return hooks


def recipients(db: Database, team: dict) -> list[str]:
    """E-Mail-Empfänger: Adressen der (aktiven) Mitglieder plus die weiteren Adressen."""
    users = [u for u in (team.get("member_users") or "").split(",") if u]
    found = []
    if users:
        marks = ",".join("?" * len(users))
        found = [r["email"] for r in db.query(f"SELECT email FROM users WHERE username IN ({marks}) "
                                              "AND disabled = 0 AND email != '' ORDER BY username", tuple(users))]
    return list(dict.fromkeys(found + [e for e in (team.get("emails") or "").split(",") if e]))


def list_teams(db: Database) -> list[dict]:
    teams = db.query("SELECT * FROM teams ORDER BY name COLLATE NOCASE")
    counts = {r["team_id"]: r["n"] for r in db.query("SELECT team_id, COUNT(*) AS n FROM hosts WHERE team_id IS NOT "
                                                       "NULL GROUP BY team_id")}
    for t in teams:
        t["host_count"] = counts.get(t["id"], 0)
        t["email_list"] = [e for e in (t["emails"] or "").split(",") if e]
        t["user_list"] = [u for u in (t.get("member_users") or "").split(",") if u]
        t["webhooks"] = webhooks(t)
        t["recipients"] = recipients(db, t)
    return teams


def get_team(db: Database, tid) -> dict | None:
    if tid in (None, ""):
        return None
    return db.one("SELECT * FROM teams WHERE id = ?", (int(tid),)) if str(tid).isdigit() else \
        db.one("SELECT * FROM teams WHERE name = ?", (str(tid),))


def save(db: Database, data: dict, tid: int | None = None) -> int:
    clash = db.one("SELECT id FROM teams WHERE name = ? AND id != ?", (data["name"], tid or 0))
    if clash:
        raise ValueError(f"Team „{data['name']}“ gibt es schon")
    hooks = json.dumps(data["webhooks"])
    contact = data.get("contact")
    if tid:
        if contact is not None:
            db.execute("UPDATE teams SET contact = ? WHERE id = ?", (contact, tid))
        db.execute("UPDATE teams SET name = ?, emails = ?, member_users = ?, webhooks_json = ?, slack_webhook = '', "
                   "description = ? WHERE id = ?",
                   (data["name"], data["emails"], data["member_users"], hooks, data["description"], tid))
        return tid
    return int(db.execute("INSERT INTO teams(name, emails, member_users, webhooks_json, description, contact, "
                          "created_at) VALUES(?, ?, ?, ?, ?, ?, ?)", (data["name"], data["emails"], data["member_users"], hooks,
                                                       data["description"], contact or "", now())).lastrowid)


def delete(db: Database, tid: int) -> None:
    db.execute("UPDATE hosts SET team_id = NULL WHERE team_id = ?", (tid,))
    db.execute("UPDATE host_groups SET team_id = NULL WHERE team_id = ?", (tid,))
    db.execute("UPDATE proxmox_vms SET team_id = NULL WHERE team_id = ?", (tid,))
    db.execute("DELETE FROM team_rules WHERE team_id = ?", (tid,))
    db.execute("DELETE FROM teams WHERE id = ?", (tid,))


def team_map(db: Database) -> dict[str, dict]:
    """host_id -> Team (direkt zugewiesen, sonst über die erste Gruppe mit Team, alphabetisch, sonst die erste passende Regel
    der automatischen Zuordnung)."""
    teams = {t["id"]: t for t in db.query("SELECT * FROM teams")}
    if not teams:
        return {}
    out: dict[str, dict] = {}
    from . import groups, teamrules
    with_team = [g for g in groups.list_groups(db) if g.get("team_id") in teams]
    if with_team:
        idx = groups._Index(db, with_team)
        for g in sorted(with_team, key=lambda g: g["name"].lower()):
            for h in idx.hosts:
                if h["id"] not in out and groups.matches(h, g["rules"], idx):
                    out[h["id"]] = dict(teams[g["team_id"]], via=f"Gruppe {g['name']}")
    for hid, r in teamrules.assign(db, idx.hosts if with_team else db.list_hosts()).items():
        out.setdefault(hid, dict(teams[r["team_id"]], via=f"Regel {r['text']}"))
    for r in db.query("SELECT id, team_id FROM hosts WHERE team_id IS NOT NULL"):
        if r["team_id"] in teams:
            out[r["id"]] = dict(teams[r["team_id"]], via="direkt")
    return out


def contact_of(own: str | None, team: dict | None) -> tuple[str, bool]:
    """Wirksamer Ansprechpartner: der eigene, sonst der des Teams. -> (Text, kommt vom Team)"""
    own, default = (own or "").strip(), ((team or {}).get("contact") or "").strip()
    return (own, False) if own else (default, bool(default))


def overview(db: Database) -> tuple[list[dict], list[dict]]:
    """Teams mit ihren Hosts (``members``, je mit ``via``) und VMs ohne Agent (``vms``), dazu die Hosts ohne Team."""
    tlist = list_teams(db)
    tmap = team_map(db)
    hosts = {h["id"]: h for h in db.list_hosts()}
    members: dict[int, list] = {}
    for hid, t in tmap.items():
        if hid in hosts:
            members.setdefault(t["id"], []).append(dict(hosts[hid], via=t["via"]))
    agentless = vms_with_team(db)
    for t in tlist:
        t["vms"] = agentless.get(t["id"], [])
        t["members"] = sorted(members.get(t["id"], []), key=lambda h: h["hostname"].lower())
    without = sorted((h for h in hosts.values() if h["id"] not in tmap), key=lambda h: h["hostname"].lower())
    return tlist, without


def set_host_owner(db: Database, host_id: str, team: dict | None, contact: str = "", location: str = "",
                   notes: str = "") -> None:
    """Verantwortung eines Hosts: Team (None = keins), Ansprechpartner, Standort, Notizen."""
    db.execute("UPDATE hosts SET team_id = ?, contact = ?, location = ?, notes = ? WHERE id = ?",
               (team["id"] if team else None, (contact or "").strip()[:200], (location or "").strip()[:200],
                (notes or "").strip()[:2000], host_id))


def set_group_team(db: Database, gid: int, team: dict | None) -> None:
    db.execute("UPDATE host_groups SET team_id = ? WHERE id = ?", (team["id"] if team else None, gid))


def set_vm_team(db: Database, cluster_id: int, vmid: int, team: dict | None) -> None:
    """Team einer VM ohne Agent. Meldet sich später ein Agent, übernimmt dessen Maschine das Team (vms.link)."""
    db.execute("UPDATE proxmox_vms SET team_id = ? WHERE cluster_id = ? AND vmid = ? AND template = 0",
               (team["id"] if team else None, cluster_id, vmid))


def vms_with_team(db: Database) -> dict[int, list[dict]]:
    out: dict[int, list[dict]] = {}
    for v in db.query("SELECT cluster_id, vmid, name, team_id FROM proxmox_vms WHERE team_id IS NOT NULL AND host_id IS NULL "
                      "AND template = 0 ORDER BY LOWER(name), vmid"):
        out.setdefault(v["team_id"], []).append(v)
    return out


def team_for_vm(db: Database, ref: str | None) -> dict | None:
    """Team einer VM ohne Agent; ref = <cluster_id>/<vmid>. Mit Agent gilt das Team der Maschine."""
    cid, _, vmid = (ref or "").partition("/")
    if not (cid.isdigit() and vmid.isdigit()):
        return None
    return db.one("SELECT t.* FROM teams t JOIN proxmox_vms v ON v.team_id = t.id WHERE v.cluster_id = ? AND v.vmid = ? "
                  "AND v.host_id IS NULL", (int(cid), int(vmid)))


def team_for_host(db: Database, host_id: str) -> dict | None:
    return team_map(db).get(host_id)
