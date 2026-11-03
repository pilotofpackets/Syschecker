"""Hostgruppen: benannte Hostmengen nach Regeln – Grundlage für Update-Wellen und Rechte pro Gruppe.

Ein Host gehört zur Gruppe, wenn er **eine** der Regeln erfüllt (oder-verknüpft):
- Tags (z. B. ``proxy``), Profile, Software-Kategorien (z. B. „Webserver / Proxy“),
- installierte Pakete/Dienste (Muster wie ``haproxy`` oder ``nginx*``),
- Hostnamen-Muster (``rp-*``), Betriebssystem (``ubuntu`` oder ``ubuntu 24.04``), feste Hosts.
Optional schränkt „nur mit Tag“ zusätzlich ein (und-verknüpft), z. B. alle Proxys, aber nur mit Tag ``prod``.
Ausgeschlossene Hosts gehören nie dazu.
"""

from __future__ import annotations

import fnmatch
import json
import re

from .db import Database, now

NAME_RE = re.compile(r"^[A-Za-z0-9ÄÖÜäöüß][A-Za-z0-9ÄÖÜäöüß _.\-/]{0,59}$")
RULE_KEYS = ("tags", "profiles", "categories", "packages", "hostnames", "os", "hosts", "only_tags", "exclude_hosts")
LABELS = {"tags": "Tags", "profiles": "Profile", "categories": "Software-Kategorien", "packages": "Pakete/Dienste",
          "hostnames": "Hostnamen-Muster", "os": "Betriebssystem", "hosts": "feste Hosts",
          "only_tags": "nur mit Tag", "exclude_hosts": "ausgenommen"}


def _lines(value) -> list[str]:
    """Liste aus Mehrfachauswahl und/oder Freitext (Zeilen oder Komma) – ohne Doppelte, Reihenfolge bleibt."""
    items = value if isinstance(value, list) else [value]
    out = []
    for item in items:
        out += [p.strip() for p in re.split(r"[\n,]", str(item or "")) if p.strip()]
    return list(dict.fromkeys(out))[:500]


def clean(form: dict) -> dict:
    name = str(form.get("name") or "").strip()
    if not NAME_RE.match(name):
        raise ValueError("Name: Buchstaben, Ziffern, Leerzeichen und . _ - / (max. 60 Zeichen)")
    rules = {k: _lines(form.get(k)) for k in RULE_KEYS}
    if not any(rules[k] for k in RULE_KEYS if k not in ("only_tags", "exclude_hosts")):
        raise ValueError("Mindestens eine Regel angeben (z. B. Tag, Paket oder Hostnamen-Muster)")
    return {"name": name, "description": str(form.get("description") or "").strip()[:300], "rules": rules}


def preview(db: Database, rules: dict) -> list[dict]:
    """Welche Hosts würden diese (noch nicht gespeicherten) Regeln treffen?"""
    rules = {k: _lines(rules.get(k)) for k in RULE_KEYS}
    if not any(rules[k] for k in RULE_KEYS if k not in ("only_tags", "exclude_hosts")):
        return []
    idx = _Index(db, [{"rules": rules}])
    return [h for h in idx.hosts if matches(h, rules, idx)]


OS_NAMES = {"ubuntu": "Ubuntu", "debian": "Debian", "rocky": "Rocky Linux", "almalinux": "AlmaLinux",
            "fedora": "Fedora", "rhel": "Red Hat Enterprise Linux", "centos": "CentOS", "opensuse-leap": "openSUSE Leap",
            "sles": "SUSE Linux Enterprise", "arch": "Arch Linux", "windows": "Windows", "macos": "macOS"}


def os_choices(hosts: list[dict], selected: list[str] = ()) -> list[tuple[str, str]]:
    """Betriebssysteme der vorhandenen Hosts für die Auswahl: je System „alle Versionen“ und jede Version."""
    out: dict = {}
    for h in hosts:
        os_id, ver = (h.get("os_id") or "").lower(), h.get("os_version") or ""
        if not os_id:
            continue
        name = OS_NAMES.get(os_id, os_id.capitalize())
        out.setdefault(os_id, f"{name} (alle Versionen)")
        if ver:
            out.setdefault(f"{os_id} {ver}".lower(), h.get("os_pretty") or f"{name} {ver}")
    for v in selected or []:
        out.setdefault(v, v)
    return sorted(out.items(), key=lambda kv: (kv[0].split(" ")[0], " " in kv[0], kv[0]))


def list_groups(db: Database) -> list[dict]:
    rows = db.query("SELECT * FROM host_groups ORDER BY name COLLATE NOCASE")
    for r in rows:
        r["rules"] = json.loads(r.pop("rules_json") or "{}")
    return rows


def get_group(db: Database, name_or_id) -> dict | None:
    col = "id" if str(name_or_id).isdigit() else "name"
    row = db.one(f"SELECT * FROM host_groups WHERE {col} = ?", (name_or_id,))
    if row:
        row["rules"] = json.loads(row.pop("rules_json") or "{}")
    return row


def save(db: Database, data: dict, gid: int | None = None) -> int:
    if gid:
        old = get_group(db, gid)
        db.execute("UPDATE host_groups SET name = ?, description = ?, rules_json = ? WHERE id = ?",
                   (data["name"], data["description"], json.dumps(data["rules"]), gid))
        if old and old["name"] != data["name"]:       # Umbenennen: Verweise mitziehen
            db.execute("UPDATE schedules SET group_name = ? WHERE group_name = ?", (data["name"], old["name"]))
            for u in db.query("SELECT username, host_groups FROM users WHERE host_groups != ''"):
                names = [data["name"] if n == old["name"] else n for n in u["host_groups"].split(",")]
                db.execute("UPDATE users SET host_groups = ? WHERE username = ?", (",".join(names), u["username"]))
        return gid
    cur = db.execute("INSERT INTO host_groups(name, description, rules_json, created_at) VALUES(?, ?, ?, ?)",
                     (data["name"], data["description"], json.dumps(data["rules"]), now()))
    return int(cur.lastrowid)


def delete(db: Database, gid: int) -> None:
    db.execute("DELETE FROM host_groups WHERE id = ?", (gid,))


def used_by_schedule(db: Database, name: str) -> str | None:
    """Name eines Zeitplans, der die Gruppe verwendet (dann darf sie nicht gelöscht werden)."""
    row = db.one("SELECT name FROM schedules WHERE group_name = ? LIMIT 1", (name,))
    return row["name"] if row else None


def assign_host(db: Database, host: dict, wanted: set) -> list[str]:
    """Host direkt (als „fester Host“) genau den Gruppen ``wanted`` zuweisen bzw. aus den übrigen entfernen.

    Regel-Mitgliedschaften bleiben unberührt. Liefert die Namen der geänderten Gruppen."""
    changed = []
    for g in list_groups(db):
        fixed = list(g["rules"].get("hosts") or [])
        has = host["hostname"] in fixed or host["id"] in fixed
        if g["name"] in wanted and not has:
            fixed.append(host["hostname"])
        elif g["name"] not in wanted and has:
            fixed = [x for x in fixed if x not in (host["hostname"], host["id"])]
        else:
            continue
        g["rules"]["hosts"] = fixed
        save(db, {"name": g["name"], "description": g["description"], "rules": g["rules"]}, g["id"])
        changed.append(g["name"])
    return changed


class _Index:
    """Nachschlagedaten für viele Gruppen auf einmal (eine Abfrage je Art statt je Host)."""

    def __init__(self, db: Database, groups: list[dict]):
        self.hosts = db.list_hosts()
        self.categories: dict[str, set] = {}
        for r in db.query("SELECT DISTINCT host_id, category FROM host_software"):
            self.categories.setdefault(r["host_id"], set()).add(r["category"])
        patterns = {p for g in groups for p in g["rules"].get("packages") or []}
        self.packages: dict[str, set] = {}
        if patterns:
            exact = [p for p in patterns if not any(c in p for c in "*?[")]
            wild = [p for p in patterns if p not in exact]
            rows = []
            if exact:
                rows += db.query(f"SELECT host_id, name FROM packages WHERE name IN ({','.join('?' * len(exact))})",
                                 tuple(exact))
            for p in wild:
                rows += db.query("SELECT host_id, name FROM packages WHERE name GLOB ?", (p,))
            for p in patterns:                       # laufende systemd-Dienste (haproxy -> haproxy.service)
                rows += db.query("SELECT host_id, name FROM services WHERE active = 'active' AND "
                                 "(name GLOB ? OR name GLOB ?)", (p, p + ".service"))
            for r in rows:
                self.packages.setdefault(r["host_id"], set()).add(r["name"])


def _tags(host: dict) -> set:
    return {t.strip().lower() for t in (host.get("tags") or "").split(",") if t.strip()}


def matches(host: dict, rules: dict, idx: _Index) -> bool:
    hid = host["id"]
    if hid in (rules.get("exclude_hosts") or []) or host.get("hostname") in (rules.get("exclude_hosts") or []):
        return False
    only = {t.lower() for t in rules.get("only_tags") or []}
    if only and not (only & _tags(host)):
        return False
    tags = {t.lower() for t in rules.get("tags") or []}
    if tags & _tags(host):
        return True
    if host.get("profile") and host["profile"] in (rules.get("profiles") or []):
        return True
    if set(rules.get("categories") or []) & idx.categories.get(hid, set()):
        return True
    if rules.get("packages"):
        have = idx.packages.get(hid, set())
        for p in rules["packages"]:
            if any(fnmatch.fnmatchcase(n, p) or fnmatch.fnmatchcase(n, p + ".service") for n in have):
                return True
    for pat in rules.get("hostnames") or []:
        if fnmatch.fnmatch((host.get("hostname") or "").lower(), pat.lower()):
            return True
    os_key = f"{host.get('os_id') or ''} {host.get('os_version') or ''}".strip().lower()
    for o in rules.get("os") or []:
        o = o.lower()
        if os_key == o or os_key.split(" ")[0] == o:
            return True
    return hid in (rules.get("hosts") or []) or host.get("hostname") in (rules.get("hosts") or [])


def members(db: Database, group: dict, idx: _Index | None = None) -> list[dict]:
    idx = idx or _Index(db, [group])
    return [h for h in idx.hosts if matches(h, group["rules"], idx)]


def member_ids(db: Database, names: list[str]) -> set:
    """Host-IDs aller genannten Gruppen (für Rechte pro Gruppe)."""
    groups = [g for g in (get_group(db, n) for n in names) if g]
    if not groups:
        return set()
    idx = _Index(db, groups)
    return {h["id"] for g in groups for h in idx.hosts if matches(h, g["rules"], idx)}


def groups_of_host(db: Database, host_id: str) -> list[str]:
    groups = list_groups(db)
    if not groups:
        return []
    idx = _Index(db, groups)
    host = next((h for h in idx.hosts if h["id"] == host_id), None)
    return [g["name"] for g in groups if host and matches(host, g["rules"], idx)]


def overview(db: Database) -> list[dict]:
    groups = list_groups(db)
    idx = _Index(db, groups)
    by_id = {h["id"]: h["hostname"] for h in idx.hosts}
    for g in groups:
        g["members"] = [h for h in idx.hosts if matches(h, g["rules"], idx)]
        # zur Anzeige: feste/ausgenommene Hosts mit Namen (früher teils als ID gespeichert)
        g["rules_display"] = {k: ([by_id.get(x, x) for x in v] if k in ("hosts", "exclude_hosts") else v)
                              for k, v in g["rules"].items()}
    return groups
