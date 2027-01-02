"""Web-Oberfläche für das erweiterte Inventar: Software-Kategorien, Konten, Netzwerk, Dienste, Suche."""

from __future__ import annotations

import ipaddress
import json
from collections import Counter, defaultdict

from fastapi import APIRouter, Depends, Form, HTTPException, Request
from fastapi.responses import HTMLResponse

from . import minversions
from .db import Database
from .deps import get_db, require_web_user, web_role
from .web import current_user, redirect, render
from .plural import count as pl_count

router = APIRouter(include_in_schema=False)


# --------------------------------------------------------------------------
# Hilfsfunktionen (auch von web.host_detail genutzt)
# --------------------------------------------------------------------------

def peer_hosts(db: Database, host: dict) -> list[str]:
    """Vergleichsgruppe: Hosts mit gleichem Profil, sonst gleicher OS-Version."""
    if host.get("profile"):
        rows = db.query("SELECT id FROM hosts WHERE profile = ? AND id != ?", (host["profile"], host["id"]))
    else:
        rows = db.query("SELECT id FROM hosts WHERE os_id IS ? AND os_version IS ? AND id != ?",
                        (host.get("os_id"), host.get("os_version"), host["id"]))
    return [r["id"] for r in rows]


def service_comparison(db: Database, host: dict) -> dict:
    """Aktivierte Dienste dieses Hosts im Vergleich zur Vergleichsgruppe."""
    peers = peer_hosts(db, host)
    mine = {r["name"] for r in db.query("SELECT name FROM services WHERE host_id = ? AND enabled = 'enabled'",
                                        (host["id"],))}
    if len(peers) < 2:
        return {"peers": len(peers), "only_here": [], "missing_here": []}
    marks = ",".join("?" * len(peers))
    counts = Counter(r["name"] for r in db.query(
        f"SELECT name FROM services WHERE enabled = 'enabled' AND host_id IN ({marks})", tuple(peers)))
    half = len(peers) / 2
    return {
        "peers": len(peers),
        "only_here": sorted(n for n in mine if counts.get(n, 0) < half),
        "missing_here": sorted(n for n, c in counts.items() if c > half and n not in mine),
    }


def fleet_service_deviations(db: Database) -> list[dict]:
    """Dienste, die innerhalb einer Vergleichsgruppe nur auf einer Minderheit aktiviert sind."""
    hosts = db.query("SELECT id, hostname, profile, os_id, os_version FROM hosts")
    groups: dict[str, list[dict]] = defaultdict(list)
    for h in hosts:
        key = f"Profil {h['profile']}" if h["profile"] else f"{h['os_id'] or '?'} {h['os_version'] or ''}"
        groups[key].append(h)
    enabled: dict[str, set] = defaultdict(set)
    for r in db.query("SELECT host_id, name FROM services WHERE enabled = 'enabled'"):
        enabled[r["host_id"]].add(r["name"])
    result = []
    for group, members in sorted(groups.items()):
        reporting = [m for m in members if enabled.get(m["id"])]
        if len(reporting) < 3:
            continue
        counts = Counter(n for m in reporting for n in enabled[m["id"]])
        for name, c in sorted(counts.items()):
            if c < len(reporting) / 2:
                result.append({"group": group, "service": name, "kind": "nur auf wenigen aktiviert",
                               "hosts": [m for m in reporting if name in enabled[m["id"]]], "of": len(reporting)})
            elif c < len(reporting):
                result.append({"group": group, "service": name, "kind": "fehlt auf einigen",
                               "hosts": [m for m in reporting if name not in enabled[m["id"]]], "of": len(reporting)})
    return result


def host_inventory_context(db: Database, host: dict, tab: str) -> dict:
    hid = host["id"]
    ctx: dict = {}
    if tab == "software":
        ctx["software"] = db.query("SELECT * FROM host_software WHERE host_id = ? ORDER BY category, name", (hid,))
        ctx["added"] = db.query("SELECT name, arch, version FROM packages WHERE host_id = ? AND added = 1 "
                                "ORDER BY name", (hid,))
    elif tab == "services":
        ctx["services"] = db.query("SELECT * FROM services WHERE host_id = ? ORDER BY name", (hid,))
        ctx["service_cmp"] = service_comparison(db, host)
    elif tab == "accounts":
        rows = db.query("SELECT * FROM host_users WHERE host_id = ? ORDER BY system, uid", (hid,))
        for r in rows:
            r["keys"] = json.loads(r.pop("ssh_keys") or "[]")
        from . import accountops
        ctx["accounts"] = accountops.annotate(db, rows)
        last = db.one("SELECT * FROM jobs WHERE host_id = ? AND type = 'ssh_password' ORDER BY id DESC LIMIT 1",
                      (hid,))
        if last:
            last["params"] = json.loads(last.get("params_json") or "{}")
        ctx["ssh_pw_job"] = last
        ctx["ssh_lost"] = accountops.lost_ssh(db, hid)
        from . import serviceaccess
        reason = serviceaccess.supported(host)
        ctx.update(access_items=serviceaccess.reported(host), access_reason=reason,
                   access_outdated=serviceaccess.MIN_AGENT in reason, access_open_codes=serviceaccess.OPEN_CODES)
        by_name = {e["name"]: e for e in ctx["access_items"]}
        for r in ctx["accounts"]:
            r["access"] = by_name.get(r["name"])
    elif tab == "network":
        ctx["ports"] = db.query("SELECT * FROM listening_ports WHERE host_id = ? ORDER BY loopback, port", (hid,))
    return ctx


# --------------------------------------------------------------------------
# Software / Kategorien
# --------------------------------------------------------------------------

@router.get("/software", response_class=HTMLResponse)
def software(request: Request, view: str = "categories", category: str = "", q: str = "",
             user: str = Depends(require_web_user), db: Database = Depends(get_db)):
    categories = db.query("SELECT * FROM categories ORDER BY sort_order, name")
    hosts = db.query("SELECT id, hostname, profile FROM hosts ORDER BY hostname COLLATE NOCASE")
    ctx: dict = {"view": view, "categories": categories, "category": category, "q": q, "hosts": hosts}
    rows = db.query("SELECT s.*, h.hostname FROM host_software s JOIN hosts h ON h.id = s.host_id "
                    "ORDER BY s.name, h.hostname COLLATE NOCASE")
    ctx["cat_hits"] = Counter(r["category"] for r in rows)
    if view in ("categories", "hosts"):
        # Nach Kategorie: je Software die Versionen (häufigste zuerst) und wo sie laufen
        cards: dict[str, dict[str, dict]] = defaultdict(dict)
        for r in rows:
            item = cards[r["category"]].setdefault(r["name"], {
                "name": r["name"], "container": r["source"] != "package", "versions": Counter(), "hosts": []})
            item["versions"][r["version"] or "?"] += 1
            item["hosts"].append(r)
        ctx["cards"] = [{"name": c["name"], "hosts": len({h["host_id"] for i in cards[c["name"]].values() for h in i["hosts"]}),
                         "entries": sorted(cards[c["name"]].values(), key=lambda i: (-len(i["hosts"]), i["name"]))}
                        for c in categories if cards.get(c["name"])]
        ctx["empty_cats"] = [c["name"] for c in categories if not cards.get(c["name"])]
        # Je Host: Software eines Hosts in Kategorie-Reihenfolge
        order = {c["name"]: i for i, c in enumerate(categories)}
        per_host: dict[str, list] = defaultdict(list)
        for r in sorted(rows, key=lambda r: (order.get(r["category"], 999), r["name"])):
            per_host[r["host_id"]].append(r)
        ctx["per_host"] = per_host
    elif view == "added":
        ctx["added"] = db.query(
            "SELECT p.name, COUNT(DISTINCT p.host_id) AS hosts, COUNT(DISTINCT p.version) AS versions, "
            "GROUP_CONCAT(DISTINCT h.hostname) AS hostnames FROM packages p JOIN hosts h ON h.id = p.host_id "
            "WHERE p.added = 1 AND p.name LIKE ? GROUP BY p.name ORDER BY hosts DESC, p.name LIMIT 2000", (f"%{q}%",))
    return render(request, "software.html", **ctx)


@router.post("/software/categories")
def category_save(name: str = Form(...), patterns: str = Form(""), description: str = Form(""),
                  sort_order: int = Form(100), original: str = Form(""),
                  user: str = Depends(web_role("admin")), db: Database = Depends(get_db)):
    from . import hostactions
    try:
        name = hostactions.save_category(db, name, patterns, description, sort_order, original, user)
    except ValueError as e:
        return redirect("/software?view=edit", err=str(e))
    return redirect("/software?view=edit", msg=f"Kategorie {name} gespeichert")


@router.post("/software/categories/delete")
def category_delete(name: str = Form(...), user: str = Depends(web_role("admin")), db: Database = Depends(get_db)):
    from . import hostactions
    hostactions.delete_category(db, name, user)
    return redirect("/software?view=edit", msg=f"Kategorie {name} gelöscht")


# --------------------------------------------------------------------------
# Konten
# --------------------------------------------------------------------------

def accounts_data(db: Database, filter: str = "login", q: str = "") -> dict:
    """Konten aller Hosts (gefiltert) nach Name gruppiert und SSH-Keys mit ihren Fundorten (Web und API)."""
    sql = ("SELECT u.*, h.hostname FROM host_users u JOIN hosts h ON h.id = u.host_id WHERE u.name LIKE ? ")
    if filter == "login":
        sql += "AND u.login = 1 "
    elif filter == "admin":
        sql += "AND u.admin = 1 "
    elif filter == "human":
        sql += "AND u.system = 0 AND u.uid != 0 "
    elif filter == "keys":
        sql += "AND u.key_count > 0 "
    elif filter == "risky":
        sql += "AND ((u.password = 'empty' AND u.login = 1) OR (u.system = 1 AND u.key_count > 0 AND u.name != 'root')) "
    rows = db.query(sql + "ORDER BY u.name, h.hostname", (f"%{q}%",))
    from . import serviceaccess
    access = serviceaccess.everywhere(db)
    for r in rows:
        r["service_access"] = access.get((r["host_id"], r["name"]), "")     # darf nur diesen Befehl
    if filter == "risky":                     # Schlüssel an einem Systemkonto: beim Dienstzugang gewollt
        rows = [r for r in rows if not r["service_access"] or (r["password"] == "empty" and r["login"])]
    by_name: dict[str, list] = defaultdict(list)
    for r in rows:
        r["keys"] = json.loads(r.pop("ssh_keys") or "[]")
        by_name[r["name"]].append(r)
    host_total = db.one("SELECT COUNT(*) AS n FROM hosts WHERE user_count > 0 OR admin_count > 0")["n"]
    # SSH-Keys: welcher Key ist wo hinterlegt?
    keys: dict[str, dict] = {}
    for r in db.query("SELECT u.name, u.ssh_keys, h.hostname, h.id FROM host_users u "
                      "JOIN hosts h ON h.id = u.host_id WHERE u.key_count > 0"):
        for k in json.loads(r["ssh_keys"] or "[]"):
            e = keys.setdefault(k["fingerprint"], {"fingerprint": k["fingerprint"], "type": k.get("type"),
                                                   "comments": set(), "where": []})
            if k.get("comment"):
                e["comments"].add(k["comment"])
            e["where"].append({"user": r["name"], "hostname": r["hostname"], "host_id": r["id"]})
    # Kennzahlen (verschiedene Kontonamen) für die Filter-Leiste
    counts = db.one("SELECT COUNT(DISTINCT CASE WHEN login = 1 THEN name END) AS login, "
                    "COUNT(DISTINCT CASE WHEN system = 0 AND uid != 0 THEN name END) AS human, "
                    "COUNT(DISTINCT CASE WHEN admin = 1 THEN name END) AS admin, "
                    "COUNT(DISTINCT CASE WHEN key_count > 0 THEN name END) AS keys, "
                    "COUNT(DISTINCT CASE WHEN (password = 'empty' AND login = 1) OR (system = 1 AND key_count > 0 "
                    "AND name != 'root') THEN name END) AS risky, COUNT(DISTINCT name) AS \"all\" FROM host_users")
    if access:
        counts["risky"] = len({r["name"] for r in db.query(
            "SELECT host_id, name, password, login FROM host_users WHERE (password = 'empty' AND login = 1) OR "
            "(system = 1 AND key_count > 0 AND name != 'root')")
            if (r["host_id"], r["name"]) not in access or (r["password"] == "empty" and r["login"])})
    return {"by_name": sorted(by_name.items()), "host_total": host_total, "counts": counts,
            "keys": sorted(keys.values(), key=lambda k: -len(k["where"]))}


@router.get("/accounts", response_class=HTMLResponse)
def accounts(request: Request, filter: str = "login", q: str = "", user: str = Depends(require_web_user),
             db: Database = Depends(get_db)):
    return render(request, "accounts.html", filter=filter, q=q, **accounts_data(db, filter, q))


# --------------------------------------------------------------------------
# Netzwerk
# --------------------------------------------------------------------------

def _sort_key(addr: str):
    try:
        ip = ipaddress.ip_address(addr)
        return (ip.version, int(ip))
    except ValueError:
        return (9, 0)


def network_data(db: Database, q: str = "", show_virtual: str = "") -> dict:
    """IP-Adressen nach Subnetz, DNS, Gateways, Schnittstellen, offene Ports und Firewalls (Web und API)."""
    sql = ("SELECT a.*, h.hostname FROM ip_addresses a JOIN hosts h ON h.id = a.host_id "
           "WHERE (a.address LIKE ? OR a.mac LIKE ? OR h.hostname LIKE ? OR a.network LIKE ?) ")
    if not show_virtual:
        sql += "AND a.virtual = 0 AND a.scope = 'global' "
    like = f"%{q}%"
    rows = db.query(sql, (like, like, like, like))
    subnets: dict[str, list] = defaultdict(list)
    counts = Counter((r["address"]) for r in rows if not r["virtual"] and r["scope"] == "global")
    for r in rows:
        r["duplicate"] = counts[r["address"]] > 1
        subnets[r["network"] or "?"].append(r)
    subnet_list = []
    for net, members in subnets.items():
        members.sort(key=lambda r: _sort_key(r["address"]))
        try:
            n = ipaddress.ip_network(net)
            size = n.num_addresses - (2 if n.version == 4 and n.prefixlen < 31 else 0)
        except ValueError:
            size = None
        subnet_list.append({"network": net, "members": members, "size": size,
                            "used": len({m["address"] for m in members})})
    subnet_list.sort(key=lambda s: _sort_key(s["network"].split("/")[0]))

    # DNS, Gateways und Schnittstellen aus den Fakten
    dns_groups: dict[str, list] = defaultdict(list)
    gateways: dict[str, list] = defaultdict(list)
    nic_types = Counter()
    for h in db.query("SELECT id, hostname, facts_json FROM hosts ORDER BY hostname"):
        net = (json.loads(h["facts_json"] or "{}").get("net") or {})
        if not net:
            continue
        dns = net.get("dns") or {}
        key = ", ".join(dns.get("servers") or ["–"]) + (f"  (search: {' '.join(dns['search'])})"
                                                        if dns.get("search") else "")
        dns_groups[key].append(h)
        for r in net.get("routes") or []:
            if r.get("dst") == "default" and r.get("gateway"):
                gateways[f"{r['gateway']} ({r.get('family')})"].append(h)
        for i in net.get("interfaces") or []:
            if i.get("name") != "lo":
                nic_types[i.get("kind") or "?"] += 1
    ports = db.query("SELECT p.port, p.proto, COUNT(DISTINCT p.host_id) AS hosts, "
                     "GROUP_CONCAT(DISTINCT p.process) AS processes FROM listening_ports p WHERE p.loopback = 0 "
                     "GROUP BY p.port, p.proto ORDER BY p.port")
    duplicates = sorted({r["address"] for r in rows if r["duplicate"]}, key=_sort_key)
    from .baseline import excepted_hosts
    fw_ok = excepted_hosts(db, "firewall")
    firewalls = db.query("SELECT id, hostname, fw_type, fw_active, fw_default_in, fw_rule_count, exposed_ports "
                         "FROM hosts ORDER BY (fw_active IS 1), hostname COLLATE NOCASE")
    for f in firewalls:
        f["excepted"] = f["id"] in fw_ok
    from . import ipam
    snap, ipam_cfg = ipam.snapshot(db), ipam.config(db)
    ipam_nets = ipam.annotate(db, rows, subnet_list)       # Rückwärtsauflösung: Name aus dem IPAM je Adresse
    return {"subnets": subnet_list, "dns_groups": sorted(dns_groups.items(), key=lambda kv: -len(kv[1])),
            "gateways": sorted(gateways.items(), key=lambda kv: -len(kv[1])), "nic_types": nic_types,
            "ports": ports, "duplicates": duplicates, "firewalls": firewalls,
            "ipam": {"configured": ipam.configured(ipam_cfg), "provider": ipam.PROVIDERS[ipam_cfg["provider"]],
                     "fetched_at": snap.get("fetched_at"), "error": snap.get("error") or "", "networks": ipam_nets,
                     "missing": sum(len(n["missing"]) for n in ipam_nets)}}


@router.get("/network", response_class=HTMLResponse)
def network(request: Request, q: str = "", show_virtual: str = "", user: str = Depends(require_web_user),
            db: Database = Depends(get_db)):
    return render(request, "network.html", q=q, show_virtual=show_virtual, **network_data(db, q, show_virtual))


# --------------------------------------------------------------------------
# Suche
# --------------------------------------------------------------------------

@router.get("/search", response_class=HTMLResponse)
def search(request: Request, q: str = "", user: str = Depends(require_web_user), db: Database = Depends(get_db)):
    q = q.strip()
    res: dict = {}
    if len(q) >= 2:
        like = f"%{q}%"
        res["hosts"] = db.query("SELECT id, hostname, os_pretty, primary_ip FROM hosts WHERE hostname LIKE ? "
                                "OR fqdn LIKE ? OR primary_ip LIKE ? OR machine_id LIKE ? ORDER BY hostname LIMIT 50",
                                (like, like, like, like))
        res["ips"] = db.query("SELECT a.*, h.hostname FROM ip_addresses a JOIN hosts h ON h.id = a.host_id "
                              "WHERE a.address LIKE ? OR a.mac LIKE ? ORDER BY a.address LIMIT 100", (like, like))
        res["packages"] = db.query("SELECT name, COUNT(DISTINCT host_id) AS hosts FROM packages WHERE name LIKE ? "
                                   "GROUP BY name ORDER BY name LIMIT 50", (like,))
        res["accounts"] = db.query("SELECT name, COUNT(*) AS hosts, MAX(admin) AS admin FROM host_users "
                                   "WHERE name LIKE ? GROUP BY name ORDER BY name LIMIT 50", (like,))
        res["containers"] = db.query("SELECT c.name, c.image, c.host_id, h.hostname FROM containers c "
                                     "JOIN hosts h ON h.id = c.host_id WHERE c.name LIKE ? OR c.image LIKE ? "
                                     "ORDER BY c.name LIMIT 50", (like, like))
        res["services"] = db.query("SELECT name, COUNT(*) AS hosts FROM services WHERE name LIKE ? "
                                   "GROUP BY name ORDER BY name LIMIT 50", (like,))
    return render(request, "search.html", q=q, res=res)


@router.get("/min-versions", response_class=HTMLResponse)
def min_versions(request: Request, user: str = Depends(require_web_user), db: Database = Depends(get_db)):
    rules = db.query("SELECT * FROM min_versions ORDER BY package, os_filter")
    hits = minversions.violations(db)
    for r in rules:
        r["affected"] = [v for v in hits if v["rule_id"] == r["id"]]
    os_list = [f"{r['os_id']} {r['os_version']}" for r in db.query(
        "SELECT DISTINCT os_id, os_version FROM hosts WHERE os_id IS NOT NULL ORDER BY os_id, os_version")]
    return render(request, "min_versions.html", rules=rules, os_list=os_list)


@router.post("/min-versions")
def min_version_add(request: Request, package: str = Form(...), min_version: str = Form(...),
                    os_filter: str = Form(""), reason: str = Form(""), severity: str = Form("critical"),
                    user: str = Depends(web_role("admin")), db: Database = Depends(get_db)):
    from .api import create_min_version
    try:
        rule_id = create_min_version(db, {"package": package, "min_version": min_version, "os_filter": os_filter,
                                          "reason": reason, "severity": severity}, user)
    except HTTPException as e:
        return redirect("/min-versions", err=str(e.detail))
    minversions.notify_new(request.app.state.notifier, minversions.refresh_hits(db))
    n = len(minversions.violations(db, rule_id=rule_id))
    return redirect("/min-versions", msg=f"Mindestversion angelegt – {pl_count(n, 'Host|Hosts')} betroffen")


@router.post("/min-versions/{rule_id}/delete")
def min_version_delete(rule_id: int, user: str = Depends(web_role("admin")), db: Database = Depends(get_db)):
    db.execute("DELETE FROM min_versions WHERE id = ?", (rule_id,))
    db.audit(user, "min_version.delete", str(rule_id))
    return redirect("/min-versions", msg="Mindestversion gelöscht")


@router.post("/min-versions/{rule_id}/upgrade")
def min_version_upgrade(rule_id: int, user: str = Depends(web_role("operator")), db: Database = Depends(get_db)):
    from . import hostactions
    hits = hostactions.min_version_upgrade(db, rule_id, user)
    return redirect("/jobs", msg=f"{pl_count(len(hits), 'Update-Job|Update-Jobs')} angelegt")


@router.get("/services/{name}", response_class=HTMLResponse)
def service_detail(request: Request, name: str, user: str = Depends(require_web_user),
                   db: Database = Depends(get_db)):
    rows = db.query("SELECT s.*, h.hostname FROM services s JOIN hosts h ON h.id = s.host_id WHERE s.name = ? "
                    "ORDER BY h.hostname", (name,))
    if not rows:
        raise HTTPException(status_code=404, detail="Dienst nicht gefunden")
    return render(request, "service.html", name=name, rows=rows)


# --------------------------------------------------------------------------
# Dashboard
# --------------------------------------------------------------------------

NO_INVENTORY = "noch kein Inventar"


def _dist(rows: list[dict], key: str, label=None, link=None, limit: int = 12, counts: dict | None = None) -> dict:
    """Verteilung als sortierte Balkenliste; der Rest wird zu 'Weitere' zusammengefasst. Statt rows/key gehen auch
    fertige Zähler (counts)."""
    counts = Counter(counts) if counts is not None else Counter((r.get(key) or "unbekannt") for r in rows)
    items = counts.most_common()
    head, tail = items[:limit], items[limit:]
    out = [{"label": label(k) if label else k, "value": v, "link": link(k) if link else None} for k, v in head]
    if tail:
        out.append({"label": f"{len(tail)} weitere", "value": sum(v for _, v in tail), "link": None})
    distinct = sum(1 for k, _ in items if k not in (NO_INVENTORY, "unbekannt"))   # Platzhalter zählen nicht mit
    return {"items": out, "max": max([i["value"] for i in out] or [1]), "distinct": distinct}


@router.get("/dashboard", response_class=HTMLResponse)
def dashboard_stats(request: Request, user: str = Depends(require_web_user), db: Database = Depends(get_db)):
    from urllib.parse import quote

    from .api import host_status
    settings = request.app.state.settings
    hosts = db.query("SELECT id, hostname, os_id, os_version, os_pretty, kernel, profile, pkg_manager, agent_version, "
                     "facts_json, last_seen, last_report, ping_ok_at, ping_checked_at, update_count, security_count, "
                     "reboot_required, container_count, fw_type, fw_active, admin_count FROM hosts")
    from .baseline import excepted_hosts
    fw_ok = excepted_hosts(db, "firewall")          # Grundschutz-Ausnahme: inaktive Firewall ist so gewollt
    for h in hosts:
        h["status"] = host_status(h, settings.offline_after)
        facts = json.loads(h.pop("facts_json") or "{}")
        hw = facts.get("hardware") or {}
        h["virt"] = (hw.get("virtualization") or "unbekannt").replace("none", "Bare Metal")
        h["fw"] = ("keine" if h["fw_type"] == "none" else f"{h['fw_type']} {'aktiv' if h['fw_active'] else 'inaktiv'}") \
            if h["fw_type"] else "unbekannt"
        if h["fw_type"] and not h["fw_active"] and h["id"] in fw_ok:
            h["fw"] += " (Ausnahme)"
        h["agent"] = h["agent_version"] or "unbekannt"
        h["os"] = h["os_pretty"] or (f"{h['os_id']} {h['os_version'] or ''}".strip() if h["os_id"] else
                                     NO_INVENTORY if not h["last_report"] else "unbekannt")
    status = Counter(h["status"] for h in hosts)
    containers = db.query("SELECT image, state, problem FROM containers")
    one = lambda sql, params=(): db.one(sql, params)["n"]
    kpi = {
        "hosts": len(hosts),
        "online": status.get("online", 0), "offline": status.get("offline", 0), "new": status.get("new", 0),
        "kernels": len({h["kernel"] for h in hosts if h["kernel"]}),
        "os_versions": len({h["os"] for h in hosts if h["os"] not in (NO_INVENTORY, "unbekannt")}),
        "packages": one("SELECT COUNT(DISTINCT name) AS n FROM packages"),
        "package_installs": one("SELECT COUNT(*) AS n FROM packages"),
        "containers": len(containers),
        "containers_running": sum(1 for c in containers if c["state"] == "running"),
        "images": len({c["image"] for c in containers if c["image"]}),
        "security_hosts": sum(1 for h in hosts if h["security_count"]),
        "update_hosts": sum(1 for h in hosts if h["update_count"]),
        "reboot": sum(1 for h in hosts if h["reboot_required"]),
        "below_min": one("SELECT COUNT(DISTINCT host_id) AS n FROM min_version_hits"),
        "fw_missing": sum(1 for h in hosts if h["fw_type"] is not None and not h["fw_active"] and h["id"] not in fw_ok),
        "accounts": one("SELECT COUNT(DISTINCT name) AS n FROM host_users WHERE system = 0 AND uid != 0"),
        "admins": one("SELECT COUNT(*) AS n FROM host_users WHERE admin = 1"),
        "subnets": one("SELECT COUNT(DISTINCT network) AS n FROM ip_addresses WHERE virtual = 0 AND scope = 'global'"),
        "ips": one("SELECT COUNT(*) AS n FROM ip_addresses WHERE virtual = 0 AND scope = 'global'"),
        "profiles": len({h["profile"] for h in hosts if h["profile"]}),
    }
    q = lambda v: quote(str(v), safe="")
    # Verteilungen als gleich hohe Karten: je höchstens 6 Einträge, der Rest als „n weitere“
    sw = db.query("SELECT category, COUNT(DISTINCT host_id) AS n FROM host_software GROUP BY category")
    # Maschinen ohne erstes Inventar (gerade aufgenommen) nur bei den Betriebssystemen – als „noch kein Inventar“
    # statt Fragezeichen; Kernel, Virtualisierung, Firewall usw. kennt syschecker erst mit dem Inventar
    reported = [h for h in hosts if h["last_report"]]
    dists = [
        ("Betriebssysteme", _dist(hosts, "os", link=lambda k: f"/search?q={q(k.split(' ')[0])}"
                                  if k not in (NO_INVENTORY, "unbekannt") else None, limit=6)),
        ("Kernel", _dist(reported, "kernel", link=lambda k: "/kernels", limit=6)),
        ("Profile", _dist([dict(h, profile="Proxmox-Node" if h.get("pve_node") else h["profile"] or "ohne Profil")
                           for h in hosts], "profile",
                          link=lambda k: f"/profiles/{q(k)}" if k not in ("ohne Profil", "Proxmox-Node") else None, limit=6)),
        ("Virtualisierung", _dist(reported, "virt", limit=6)),
        ("Firewall", _dist(reported, "fw", link=lambda k: "/network", limit=6)),
        ("Agent-Versionen", _dist(reported, "agent", limit=6)),
        ("Software-Kategorien", _dist([], "", counts={r["category"]: r["n"] for r in sw},
                                      link=lambda k: "/software", limit=6)),
        ("Container-Images", _dist(containers, "image", link=lambda k: f"/containers?q={q(k)}", limit=6)),
    ]
    dists = [(t, d) for t, d in dists if d["items"]]              # leere Karten (z. B. keine Container) weglassen
    # zurückgestellt (gestaffelt bzw. zurückgehalten, ohne Sicherheitsbezug) zählt nicht – wie db.update_counts
    waiting = "NOT (held_back IN ('phased', 'kept_back') AND security = 0 AND cves = '')"
    pending = db.query(f"SELECT name, COUNT(DISTINCT host_id) AS n, MAX(security) AS sec FROM updates WHERE {waiting} "
                       "GROUP BY name ORDER BY sec DESC, n DESC, name LIMIT 10")
    total_pending = one(f"SELECT COUNT(DISTINCT name) AS n FROM updates WHERE {waiting}")
    top_updates = {"items": [{"label": p["name"], "security": bool(p["sec"]), "value": p["n"],
                              "link": f"/packages/{q(p['name'])}"} for p in pending],
                   "max": max([p["n"] for p in pending] or [1]), "distinct": total_pending}
    from . import setupwizard
    me = current_user(request) or {}
    setup = setupwizard.banner(db, settings, me.get("username", "")) if me.get("role") == "admin" else None
    return render(request, "stats.html", kpi=kpi, dists=dists, top_updates=top_updates, setup=setup)
