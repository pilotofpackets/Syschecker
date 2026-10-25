"""Bestimmte Pakete auf allen Hosts aktualisieren, auf denen dafür ein Update bereitliegt (z. B. nach einer
Sicherheitslücke in Node.js oder PHP).

Die Muster (`nodejs`, `php*`, `php8.?-fpm`) löst der Server gegen die gemeldeten Updates je Host auf; jeder Host
bekommt einen Update-Job mit genau seinen Paketnamen. Der Agent aktualisiert nur, was installiert ist
(apt: `install --only-upgrade`, dnf/zypper: `upgrade`/`update`); Arch-Hosts aktualisieren immer das ganze System.
"""

from __future__ import annotations

import fnmatch
import re

from .db import Database

PATTERN_RE = re.compile(r"^[A-Za-z0-9*?][A-Za-z0-9+._:~*?\[\]-]*$")
SKIP_OS = ("windows", "macos")         # dort gibt es andere Update-Wege (Windows Update, winget, Homebrew)


def parse_patterns(value) -> list[str]:
    items = value if isinstance(value, list) else re.split(r"[\s,;]+", str(value or ""))
    out = [p.strip() for p in items if p and p.strip()]
    if not out:
        raise ValueError("Mindestens ein Paketname oder Muster angeben (z. B. nodejs oder php*)")
    bad = [p for p in out if not PATTERN_RE.match(p) or p.strip("*?") == ""]
    if bad:
        raise ValueError(f"Ungültiges Muster: {', '.join(bad[:5])} – erlaubt sind Paketnamen mit * und ?, "
                         "aber nicht nur „*“")
    return list(dict.fromkeys(out))[:50]


def plan(db: Database, patterns: list[str], security_only: bool = False, hosts: list[dict] | None = None) -> list[dict]:
    """Je Host die passenden Updates: [{host, packages: [{name, current_version, new_version, security}]}]."""
    hosts = hosts if hosts is not None else db.list_hosts()
    by_id = {h["id"]: h for h in hosts if (h.get("os_id") or "") not in SKIP_OS}
    rows = db.query("SELECT host_id, name, current_version, new_version, security FROM updates ORDER BY host_id, name")
    out: dict[str, dict] = {}
    for r in rows:
        if r["host_id"] not in by_id or (security_only and not r["security"]):
            continue
        if not any(fnmatch.fnmatchcase(r["name"], p) for p in patterns):
            continue
        entry = out.setdefault(r["host_id"], {"host": by_id[r["host_id"]], "packages": []})
        if r["name"] not in {p["name"] for p in entry["packages"]}:
            entry["packages"].append({"name": r["name"], "current_version": r["current_version"],
                                      "new_version": r["new_version"], "security": bool(r["security"])})
    return sorted(out.values(), key=lambda e: e["host"]["hostname"])


def preview(items: list[dict]) -> dict:
    return {"hosts": [{"host_id": e["host"]["id"], "hostname": e["host"]["hostname"],
                       "packages": e["packages"]} for e in items],
            "host_count": len(items), "package_count": sum(len(e["packages"]) for e in items)}


def create_jobs(db: Database, user: str, items: list[dict], immediate: bool = False) -> dict:
    """Update-Jobs anlegen (gesperrte Hosts werden ausgelassen)."""
    from .scheduling import update_lock_reason
    ids, done, locked = [], [], []
    for e in items:
        h = e["host"]
        if update_lock_reason(h, "upgrade"):
            locked.append(h["hostname"])
            continue
        from .api import PACKAGE_RE
        names = [p["name"] for p in e["packages"] if PACKAGE_RE.match(p["name"])]    # Namen kommen vom Agent
        if not names:
            continue
        ids.append(db.create_job(h["id"], "upgrade", {"packages": names, "security_only": False},
                                 created_by=user, immediate=immediate))
        done.append(h["hostname"])
    return {"job_ids": ids, "hosts": done, "skipped_locked": locked}
