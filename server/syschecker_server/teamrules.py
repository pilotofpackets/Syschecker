"""Teams automatisch zuordnen: geordnete Regeln „Maschinen mit diesen Merkmalen → Team“, z. B. alle Clients → IT-Support.

Reihenfolge beim Bestimmen des Teams: direkt an der Maschine eingetragen, dann über eine Gruppe mit Team, dann die
erste passende Regel. Nichts davon wird in die Maschine geschrieben – neue Maschinen und geänderte Regeln gelten sofort.
Innerhalb eines Merkmals reicht ein Treffer, mehrere Merkmale müssen alle zutreffen.
"""

from __future__ import annotations

import ipaddress
import json
import re
from functools import lru_cache

from .db import Database, now

ROLES = {"client": "Clients", "server": "Server"}
SYSTEMS = {"linux": "Linux", "windows": "Windows", "macos": "macOS", "ios": "iPhone/iPad"}
KEYS = ("roles", "systems", "names", "tags", "networks")
MAX_NAME = 63                       # so viel vom Namen wird geprüft
MAX_REPEATS = 4


def _list(value) -> list[str]:
    values = value if isinstance(value, (list, tuple)) else [value]
    return list(dict.fromkeys(str(v).strip() for v in values if str(v or "").strip()))[:50]


def _too_slow(p: str) -> bool:
    """Ausdrücke, die beim Suchen sehr lange rechnen können: wiederholte Klammern („(a+)+“) und viele Wiederholungen."""
    plain = re.sub(r"\[\^?\]?[^\]]*\]", "x", re.sub(r"\\.", "x", p)).replace("(?", "(")
    return bool(re.search(r"\)[*+{]", plain)) or len(re.findall(r"[*+?]|\{\d*,\d*\}", plain)) > MAX_REPEATS


def clean(form: dict) -> dict:
    """Merkmale prüfen: roles, systems, names (reguläre Ausdrücke), tags, networks (CIDR)."""
    r = {k: _list(form.get(k)) for k in KEYS}
    for key, known in (("roles", ROLES), ("systems", SYSTEMS)):
        bad = [v for v in r[key] if v not in known]
        if bad:
            raise ValueError(f"Unbekannter Wert: {bad[0]} (möglich: {', '.join(known)})")
    for p in r["names"]:
        try:
            re.compile(p)
        except re.error as e:
            raise ValueError(f"Name „{p}“ ist kein gültiger regulärer Ausdruck: {e}") from None
        if len(p) > 200 or _too_slow(p):
            raise ValueError(f"Name „{p[:60]}“: zu aufwendig – höchstens {MAX_REPEATS} Wiederholungen (* + ?) und keine "
                             "wiederholten Klammern")
    nets = []
    for n in r["networks"]:
        try:
            nets.append(str(ipaddress.ip_network(n, strict=False)))
        except ValueError:
            raise ValueError(f"Netz „{n}“: als Adresse mit Präfix angeben, z. B. 192.0.2.0/24") from None
    r["networks"] = nets
    if not any(r.values()):
        raise ValueError("Mindestens ein Merkmal angeben, z. B. die Rolle „Clients“")
    return r


@lru_cache(maxsize=256)
def _pattern(p: str) -> re.Pattern | None:
    try:
        return re.compile(p, re.I)
    except re.error:
        return None


def _system(host: dict) -> str:
    os_id = (host.get("os_id") or "").lower()
    return {"windows": "windows", "macos": "macos", "ios": "ios", "ipados": "ios"}.get(os_id, "linux")


def matches(host: dict, r: dict) -> bool:
    if r.get("roles") and (host.get("role") or "server") not in r["roles"]:
        return False
    if r.get("systems") and _system(host) not in r["systems"]:
        return False
    if r.get("names"):
        name = (host.get("hostname") or "")[:MAX_NAME]
        if not any(p and p.search(name) for p in map(_pattern, r["names"])):
            return False
    if r.get("tags"):
        have = {t.strip().lower() for t in (host.get("tags") or "").split(",")}
        if not have & {t.lower() for t in r["tags"]}:
            return False
    if r.get("networks"):
        try:
            ip = ipaddress.ip_address(host.get("primary_ip") or "")
        except ValueError:
            return False
        if not any(ip in ipaddress.ip_network(n) for n in r["networks"]):
            return False
    return True


def describe(r: dict) -> str:
    """„Clients, macOS, Name ^mb- / ^imac“ – ohne Bindewörter, damit der Text in jeder Sprache passt."""
    parts = [" / ".join(ROLES[v] for v in r.get("roles") or []), " / ".join(SYSTEMS[v] for v in r.get("systems") or [])]
    parts += [f"{label} {' / '.join(r[key])}" for label, key in (("Name", "names"), ("Tag", "tags"), ("IP", "networks"))
              if r.get(key)]
    return ", ".join(p for p in parts if p)


def list_rules(db: Database) -> list[dict]:
    rows = db.query("SELECT r.id, r.team_id, r.rules_json, t.name AS team FROM team_rules r JOIN teams t ON t.id = r.team_id "
                    "ORDER BY r.position, r.id")
    for r in rows:
        r["rules"] = {**dict.fromkeys(KEYS, []), **json.loads(r.pop("rules_json") or "{}")}
        r["text"] = describe(r["rules"])
    return rows


def get(db: Database, rid: int) -> dict | None:
    return next((r for r in list_rules(db) if r["id"] == rid), None)


def assign(db: Database, hosts: list[dict]) -> dict[str, dict]:
    """host_id -> erste passende Regel."""
    rules = list_rules(db)
    found = {h["id"]: next((r for r in rules if matches(h, r["rules"])), None) for h in hosts} if rules else {}
    return {hid: r for hid, r in found.items() if r}


def save(db: Database, team_id: int, rules: dict, rid: int | None = None) -> int:
    """Neue Regeln kommen ans Ende."""
    if rid:
        db.execute("UPDATE team_rules SET team_id = ?, rules_json = ? WHERE id = ?", (team_id, json.dumps(rules), rid))
        return rid
    pos = (db.one("SELECT MAX(position) AS p FROM team_rules")["p"] or 0) + 1
    return int(db.execute("INSERT INTO team_rules(position, team_id, rules_json, created_at) VALUES(?, ?, ?, ?)",
                          (pos, team_id, json.dumps(rules), now())).lastrowid)


def delete(db: Database, rid: int) -> None:
    db.execute("DELETE FROM team_rules WHERE id = ?", (rid,))


def reorder(db: Database, ids: list[int]) -> None:
    """Reihenfolge setzen; nicht genannte Regeln bleiben dahinter in ihrer bisherigen Reihenfolge."""
    have = [r["id"] for r in list_rules(db)]
    order = [i for i in dict.fromkeys(ids) if i in have]
    for pos, rid in enumerate(order + [i for i in have if i not in order], 1):
        db.execute("UPDATE team_rules SET position = ? WHERE id = ?", (pos, rid))


def move(db: Database, rid: int, step: int) -> None:
    ids = [r["id"] for r in list_rules(db)]
    if rid not in ids:
        return
    i = ids.index(rid)
    j = max(0, min(len(ids) - 1, i + step))
    ids.insert(j, ids.pop(i))
    reorder(db, ids)
