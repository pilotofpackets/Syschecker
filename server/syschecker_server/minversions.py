"""Mindestversionen: flottenweite Vorgaben "Paket X mindestens Version Y" (z. B. nach einer Sicherheitslücke).

Es wird nur abgeglichen und gemeldet, nichts automatisch installiert.

OS-Filter (optional): leer = alle Hosts, "ubuntu" = alle Ubuntu-Hosts, "ubuntu 24.04" = genau diese Version,
mehrere Filter durch Komma getrennt ("ubuntu 24.04, debian 13").
"""

from __future__ import annotations

from . import versions
from .db import Database, now
from .plural import count as pl_count


def os_matches(os_filter: str, host: dict) -> bool:
    filters = [f.strip().lower() for f in (os_filter or "").split(",") if f.strip()]
    if not filters:
        return True
    os_id = (host.get("os_id") or "").lower()
    os_ver = (host.get("os_version") or "").lower()
    for f in filters:
        fid, _, fver = f.partition(" ")
        if fid == os_id and (not fver or os_ver == fver or os_ver.startswith(fver + ".")):
            return True
    return False


def violations(db: Database, host_id: str | None = None, rule_id: int | None = None) -> list[dict]:
    """Alle Pakete, die unter einer Mindestversion liegen."""
    sql = ("SELECT r.id AS rule_id, r.package, r.min_version, r.os_filter, r.reason, r.severity, "
           "p.version AS installed, p.arch, h.id AS host_id, h.hostname, h.os_id, h.os_version, h.pkg_manager "
           "FROM min_versions r JOIN packages p ON p.name = r.package JOIN hosts h ON h.id = p.host_id WHERE 1=1 ")
    params: list = []
    if host_id:
        sql += "AND h.id = ? "
        params.append(host_id)
    if rule_id:
        sql += "AND r.id = ? "
        params.append(rule_id)
    result = []
    for r in db.query(sql + "ORDER BY r.package, h.hostname", tuple(params)):
        if not os_matches(r["os_filter"], r):
            continue
        flavor = versions.flavor_for(r["pkg_manager"])
        if versions.compare(r["installed"], r["min_version"], flavor) < 0:
            result.append(r)
    return result


def host_issues(db: Database, host: dict) -> list[dict]:
    return [{"kind": "min_version", "severity": v["severity"] or "warning", "package": v["package"],
             "message": f"{v['package']} {v['installed']} liegt unter Mindestversion {v['min_version']}"
                        + (f" – {v['reason']}" if v["reason"] else "")}
            for v in violations(db, host_id=host["id"])]


def refresh_hits(db: Database, host_id: str | None = None) -> list[dict]:
    """Aktualisiert die gespeicherten Treffer und liefert die *neuen* Verstöße (für Benachrichtigungen)."""
    current = violations(db, host_id=host_id)
    keys = {(v["host_id"], v["rule_id"]) for v in current}
    sql, params = "SELECT host_id, rule_id FROM min_version_hits", ()
    if host_id:
        sql, params = sql + " WHERE host_id = ?", (host_id,)
    old = {(r["host_id"], r["rule_id"]) for r in db.query(sql, params)}
    with db.tx() as c:
        for key in old - keys:
            c.execute("DELETE FROM min_version_hits WHERE host_id = ? AND rule_id = ?", key)
        for key in keys - old:
            c.execute("INSERT OR IGNORE INTO min_version_hits(host_id, rule_id, since) VALUES(?, ?, ?)",
                      (*key, now()))
    return [v for v in current if (v["host_id"], v["rule_id"]) not in old]


def notify_new(notifier, new: list[dict]) -> None:
    by_host: dict[str, list[dict]] = {}
    for v in new:
        by_host.setdefault(v["host_id"], []).append(v)
    for hid, items in by_host.items():
        host = {"id": hid, "hostname": items[0]["hostname"]}
        notifier.emit("min_version",
                      f"{host['hostname']}: {pl_count(len(items), 'Paket|Pakete')} unter Mindestversion",
                      "\n    ".join(f"{v['package']} {v['installed']} < {v['min_version']}"
                                    + (f" ({v['reason']})" if v["reason"] else "") for v in items), host)
