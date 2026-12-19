"""Paketquellen durchsuchen: Pakete für den Paketkatalog finden, die noch auf keinem Host installiert sind.

Die Suche läuft als Auftrag (``pkg_search``, nur lesen) auf einem **Referenzhost** mit Agent – je Betriebssystem
einer: Linux fragt seine eigenen Paketquellen (apt, dnf, zypper, pacman), Windows fragt winget. So stimmen Namen und
Versionen genau mit dem überein, was dort installiert würde, und syschecker braucht selbst keinen Internetzugang.
Der Auftrag steht wie jeder andere unter *Jobs*; installiert oder geändert wird dabei nichts.

**Nie auf Proxmox-Nodes** (der Agent lehnt dort ab, sie stehen auch nicht zur Auswahl) und nie auf fremden Maschinen
ohne Agent. macOS-Clients bekommen keine Installationen aus dem Katalog und fehlen deshalb ebenfalls.
"""

from __future__ import annotations

import re

from . import pkgcatalog, windows
from .db import Database

QUERY_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9+._-]{1,63}$")
MAX_RESULTS = 200
HEAD = "#syschecker-pkg-search 1"
MIN_AGENT = {"linux": "0.11.33", "windows": "0.14.4"}     # erste Agents mit pkg_search
LINUX_MANAGERS = ("apt", "dnf", "yum", "zypper", "pacman")
LAST_SETTING = "pkg_search_host"


def _kind(host: dict) -> str | None:
    if host.get("os_id") == "windows":
        return "windows"
    if host.get("os_id") in ("macos", "ios", "ipados") or host.get("pve_node"):
        return None
    return "linux" if (host.get("pkg_manager") or "") in LINUX_MANAGERS else None


def reference_hosts(db: Database) -> list[dict]:
    """Hosts, auf denen gesucht werden darf: Linux mit apt/dnf/zypper/pacman und Windows – ohne Proxmox-Nodes,
    ohne macOS. Zuletzt benutzter Host zuerst."""
    last = db.get_setting(LAST_SETTING) or ""
    out = []
    for h in db.query("SELECT id, hostname, os_id, os_pretty, pkg_manager, agent_version, last_seen, pve_node "
                      "FROM hosts ORDER BY hostname"):
        kind = _kind(h)
        if kind:
            out.append({"id": h["id"], "hostname": h["hostname"], "kind": kind, "last_seen": h["last_seen"],
                        "manager": "winget" if kind == "windows" else h["pkg_manager"],
                        "os": h["os_pretty"] or h["os_id"] or "", "agent_version": h["agent_version"] or ""})
    out.sort(key=lambda h: (h["id"] != last, h["kind"], h["hostname"].lower()))
    return out


def start(db: Database, host_id: str, query: str, by: str) -> int:
    """Suche als Auftrag auf dem Referenzhost anlegen (sofort ausgeliefert, sichtbar unter Jobs)."""
    query = (query or "").strip()
    if not QUERY_RE.match(query):
        raise ValueError("Suchbegriff: 2 bis 64 Zeichen, nur Buchstaben, Ziffern und + . _ -")
    host = next((h for h in reference_hosts(db) if h["id"] == host_id), None)
    if not host:
        raise ValueError("Diesen Host gibt es nicht oder er eignet sich nicht (Proxmox-Node, macOS, ohne Paketmanager)")
    params = {"query": query, "limit": MAX_RESULTS, "min_agent": MIN_AGENT[host["kind"]]}
    jid = db.create_job(host_id, "pkg_search", params, created_by=by, immediate=True, explicit=True)
    db.set_setting(LAST_SETTING, host_id)
    db.audit(by, "pkgcatalog.search", f"„{query}“ auf {host['hostname']} ({host['manager']}) – Job #{jid}")
    return jid


def parse(output: str) -> dict:
    """Ausgabe des Agents: Kopfzeile ``#syschecker-pkg-search 1 manager=… query=…``, dann je Treffer
    ``Name<TAB>Version<TAB>Beschreibung`` (Linux) bzw. ``Id<TAB>Version<TAB>Name`` (winget)."""
    out = {"manager": "", "query": "", "items": [], "note": ""}
    lines = (output or "").splitlines()
    start_at = next((i for i, line in enumerate(lines) if line.startswith(HEAD)), None)
    if start_at is None:
        return out
    for part in lines[start_at][len(HEAD):].split():
        key, _, value = part.partition("=")
        if key in ("manager", "query"):
            out[key] = value
    for line in lines[start_at + 1:]:
        if line.startswith("#"):
            out["note"] = out["note"] or line.lstrip("# ").strip()
            continue
        if line.startswith("--- stderr ---"):
            break
        parts = line.split("\t")
        if len(parts) < 2 or not windows.PKG_ID_RE.match(parts[0]):
            continue
        third = parts[2].strip() if len(parts) > 2 else ""
        if out["manager"] == "winget":
            out["items"].append({"name": parts[0], "version": parts[1].strip(), "label": third, "summary": ""})
        elif pkgcatalog.PACKAGE_RE.match(parts[0]):
            out["items"].append({"name": parts[0], "version": parts[1].strip(), "label": "", "summary": third})
        if len(out["items"]) >= MAX_RESULTS:
            break
    return out


def job_for(db: Database, job_id: int) -> dict | None:
    job = db.get_job(job_id)
    return job if job and job.get("type") == "pkg_search" else None


def results(db: Database, job: dict) -> dict:
    """Treffer eines Suchauftrags, mit „steht schon im Katalog“."""
    res = parse(job.get("output") or "") if job.get("status") == "success" else {"manager": "", "items": [], "note": ""}
    res["windows"] = res["manager"] == "winget"
    known = ({p["package_id"] for p in windows.programs(db) if p["manager"] == "winget"} if res["windows"]
             else pkgcatalog.names(db) | {r["rpm_name"] for r in pkgcatalog.entries(db) if r["rpm_name"]})
    for it in res["items"]:
        it["in_catalog"] = it["name"] in known
    return res


def add(db: Database, job: dict, names: list[str], category: str, by: str) -> list[str]:
    """Ausgewählte Treffer in den Paketkatalog (Linux) bzw. den Windows-Programmkatalog (winget) aufnehmen."""
    res = results(db, job)
    pick = {it["name"]: it for it in res["items"] if it["name"] in set(names) and not it["in_catalog"]}
    category = (category or "").strip()[:40] or pkgcatalog.CATEGORY_DEFAULT
    added = []
    for name, it in pick.items():
        try:
            if res["windows"]:
                windows.save_program(db, {"manager": "winget", "package_id": name, "label": it["label"] or name,
                                          "category": category})
            else:
                pkgcatalog.save(db, pkgcatalog.clean({"name": name, "category": category,
                                                      "description": it["summary"]}))
            added.append(name)
        except (ValueError, windows.WindowsError):
            continue
    if added:
        db.audit(by, "pkgcatalog.import", ("winget: " if res["windows"] else "") + ", ".join(added)[:480])
    return added
