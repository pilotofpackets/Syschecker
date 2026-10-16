"""Teams: Verantwortliche für Hosts – Empfänger für gezielte Meldungen.

Ein Host gehört einem Team direkt (Host-Seite) oder über eine Hostgruppe mit Team (z. B. „Reverse-Proxys“ →
Team Netzwerk). Meldungen zu einem Host gehen zusätzlich an das Team (E-Mail-Adressen, optional eigener
Slack-Webhook) – oder, je nach Einstellung, nur an das Team.
"""

from __future__ import annotations

import re

from .db import Database, now

EMAIL_RE = re.compile(r"^[^@\s,;]+@[^@\s,;]+\.[^@\s,;]+$")
ROUTE_MODES = {"both": "an alle Empfänger und zusätzlich an das zuständige Team",
               "team": "nur an das zuständige Team (Hosts ohne Team: an alle)"}


def clean(form: dict) -> dict:
    name = str(form.get("name") or "").strip()
    if not 1 <= len(name) <= 60:
        raise ValueError("Name 1–60 Zeichen")
    emails = [e.strip() for e in re.split(r"[\s,;]+", str(form.get("emails") or "")) if e.strip()]
    bad = [e for e in emails if not EMAIL_RE.match(e)]
    if bad:
        raise ValueError(f"Ungültige E-Mail-Adresse: {bad[0]}")
    hook = str(form.get("slack_webhook") or "").strip()
    if hook and not hook.startswith("https://"):
        raise ValueError("Slack-Webhook muss mit https:// beginnen")
    return {"name": name, "emails": ",".join(dict.fromkeys(emails)), "slack_webhook": hook,
            "description": str(form.get("description") or "").strip()[:300]}


def list_teams(db: Database) -> list[dict]:
    teams = db.query("SELECT * FROM teams ORDER BY name COLLATE NOCASE")
    counts = {r["team_id"]: r["n"] for r in db.query("SELECT team_id, COUNT(*) AS n FROM hosts WHERE team_id IS NOT "
                                                       "NULL GROUP BY team_id")}
    for t in teams:
        t["host_count"] = counts.get(t["id"], 0)
        t["email_list"] = [e for e in (t["emails"] or "").split(",") if e]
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
    if tid:
        db.execute("UPDATE teams SET name = ?, emails = ?, slack_webhook = ?, description = ? WHERE id = ?",
                   (data["name"], data["emails"], data["slack_webhook"], data["description"], tid))
        return tid
    return int(db.execute("INSERT INTO teams(name, emails, slack_webhook, description, created_at) "
                          "VALUES(?, ?, ?, ?, ?)", (data["name"], data["emails"], data["slack_webhook"],
                                                    data["description"], now())).lastrowid)


def delete(db: Database, tid: int) -> None:
    db.execute("UPDATE hosts SET team_id = NULL WHERE team_id = ?", (tid,))
    db.execute("UPDATE host_groups SET team_id = NULL WHERE team_id = ?", (tid,))
    db.execute("DELETE FROM teams WHERE id = ?", (tid,))


def team_map(db: Database) -> dict[str, dict]:
    """host_id -> Team (direkt zugewiesen oder über die erste Gruppe mit Team, alphabetisch)."""
    teams = {t["id"]: t for t in db.query("SELECT * FROM teams")}
    if not teams:
        return {}
    out: dict[str, dict] = {}
    from . import groups
    with_team = [g for g in groups.list_groups(db) if g.get("team_id") in teams]
    if with_team:
        idx = groups._Index(db, with_team)
        for g in sorted(with_team, key=lambda g: g["name"].lower()):
            for h in idx.hosts:
                if h["id"] not in out and groups.matches(h, g["rules"], idx):
                    out[h["id"]] = dict(teams[g["team_id"]], via=f"Gruppe {g['name']}")
    for r in db.query("SELECT id, team_id FROM hosts WHERE team_id IS NOT NULL"):
        if r["team_id"] in teams:
            out[r["id"]] = dict(teams[r["team_id"]], via="direkt")
    return out


def overview(db: Database) -> tuple[list[dict], list[dict]]:
    """Teams mit ihren Hosts (``members``, je mit ``via``) und die Hosts ohne Team."""
    tlist = list_teams(db)
    tmap = team_map(db)
    hosts = {h["id"]: h for h in db.list_hosts()}
    members: dict[int, list] = {}
    for hid, t in tmap.items():
        if hid in hosts:
            members.setdefault(t["id"], []).append(dict(hosts[hid], via=t["via"]))
    for t in tlist:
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


def team_for_host(db: Database, host_id: str) -> dict | None:
    return team_map(db).get(host_id)
