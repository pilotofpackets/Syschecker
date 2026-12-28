"""Inventar: eine Aufstellung aller Rechner mit Hardware, Seriennummer, Betriebssystem, Support-Ende, Standort,
Inventarnummer, Händler, Anschaffung und Garantie – als Seite, CSV (Excel), JSON und über die API.

Gemeldet von den Agents: Hersteller, Modell, Seriennummer, CPU, RAM, Datenträger, Betriebssystem, IP/MAC, angemeldeter
Benutzer. Von Hand (oder per CSV-Import): Inventarnummer, Händler, Anschaffungsdatum, Garantie bis, Standort, Ansprechpartner.
"""

from __future__ import annotations

import csv
import io
import json
import re
from datetime import date

from . import dates, eol, teams
from .api import host_status
from .db import Database

DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
COLUMNS = [  # (Schlüssel, Überschrift)
    ("hostname", "Name"), ("role", "Rolle"), ("kind", "Art"), ("vendor", "Hersteller"), ("model", "Modell"),
    ("serial", "Seriennummer"), ("cpu", "CPU"), ("cores", "Kerne"), ("ram_gb", "RAM (GB)"),
    ("disk_gb", "Speicher (GB)"), ("disk_used_pct", "belegt (%)"), ("os", "Betriebssystem"),
    ("os_version", "Version"), ("eol", "Support-Ende"), ("ip", "IP"), ("mac", "MAC"), ("domain", "Domäne"),
    ("console_user", "Angemeldet"), ("location", "Standort"), ("contact", "Ansprechpartner"), ("team", "Team"),
    ("inventory_no", "Inventarnummer"), ("supplier", "Händler"), ("purchase_date", "Anschaffung"),
    ("warranty_until", "Garantie bis"),
    ("agent_version", "Agent"), ("status", "Status"), ("first_seen", "Erstmals gesehen"),
    ("last_seen", "Zuletzt gesehen"), ("baseline_score", "Grundschutz"), ("vuln_count", "Lücken"),
    ("outdated_apps", "Veraltete Programme"),
]
DATES = ("eol", "purchase_date", "warranty_until", "first_seen", "last_seen")
ROLE_LABEL = {"server": "Server", "client": "Client"}
STATUS_LABEL = {"online": "online", "offline": "offline", "away": "nicht verbunden", "new": "neu"}


def _date(ts) -> str:
    from .usertz import local
    return local(ts).date().isoformat() if ts else ""


def mac_disk(disks: list[dict]) -> tuple[int, int]:
    """Eingebaute Platte eines Macs: (Größe, belegt) in Byte. Alle APFS-Volumes eines Containers (/dev/disk3s1,
    disk3s5 …) melden jeweils die Größe des ganzen Containers – zusammengezählt wäre die Platte doppelt so groß.
    Gezählt wird nur der Container des Systems: Weitere Datenträger sind fast immer angesteckt, nicht eingebaut."""
    root = next((d for d in disks if d.get("mount") == "/"), None)
    if not root:
        return 0, 0
    total = int(root["total"])
    return total, total - int(root["free"]) if root.get("free") is not None else int(root.get("used") or 0)


def rows(db: Database, settings, role: str = "", os_family: str = "", q: str = "") -> list[dict]:
    tmap = teams.team_map(db)
    vms = {r["host_id"] for r in db.query("SELECT DISTINCT host_id FROM proxmox_vms WHERE host_id IS NOT NULL")}
    macs = {}
    for r in db.query("SELECT host_id, address, mac FROM ip_addresses WHERE mac IS NOT NULL AND mac != ''"):
        macs.setdefault(r["host_id"], {})[r["address"]] = r["mac"]
    today = date.today()
    out = []
    for h in db.query("SELECT * FROM hosts WHERE last_report IS NOT NULL ORDER BY hostname COLLATE NOCASE"):
        try:
            facts = json.loads(h.get("facts_json") or "{}")
        except ValueError:
            facts = {}
        hw, mac, win = facts.get("hardware") or {}, facts.get("macos") or {}, facts.get("windows") or {}
        fam = {"windows": "windows", "macos": "macos"}.get(h.get("os_id") or "", "linux")
        if role and (h.get("role") or "server") != role or os_family and fam != os_family:
            continue
        disks = [d for d in facts.get("disks") or [] if isinstance(d, dict) and d.get("total")]
        total, used = mac_disk(disks) if fam == "macos" else \
            (sum(int(d["total"]) for d in disks), sum(int(d.get("used") or 0) for d in disks))
        e = eol.eol_for(db, h.get("os_id") or "", h.get("os_version") or "", h.get("os_pretty") or "")
        kind = "Proxmox-VM" if h["id"] in vms else "VM" if hw.get("virtualization") else \
            "Mac" if fam == "macos" else "physisch"
        warranty = h.get("warranty_until") or ""
        row = {
            "id": h["id"], "hostname": h["hostname"], "role": ROLE_LABEL.get(h.get("role") or "server", "Server"),
            "os_family": fam, "kind": kind,
            "vendor": "Apple" if fam == "macos" else (hw.get("vendor") or ""),
            "model": (f"{mac.get('model_name') or 'Mac'} ({mac.get('model') or hw.get('product') or ''})"
                      if fam == "macos" else hw.get("product") or ""),
            "serial": hw.get("serial") or mac.get("serial") or "",
            "cpu": (hw.get("cpu") or {}).get("model") or "", "cores": (hw.get("cpu") or {}).get("cores") or "",
            "ram_gb": round((hw.get("memory_kb") or 0) / 1048576, 1) or "",
            "disk_gb": round(total / 1e9) if total else "", "disk_used_pct": round(100 * used / total) if total else "",
            "os": h.get("os_pretty") or "", "os_version": h.get("os_version") or "",
            "eol": e[0] if e else "", "eol_days": eol.days_left(e[0], today) if e else None,
            "ip": h.get("primary_ip") or "", "mac": (macs.get(h["id"]) or {}).get(h.get("primary_ip") or "", "")
            or next(iter((macs.get(h["id"]) or {}).values()), ""),
            "domain": win.get("domain") if win.get("part_of_domain") else "",
            "console_user": facts.get("console_user") or "",
            "location": h.get("location") or "", "contact": teams.contact_of(h.get("contact"), tmap.get(h["id"]))[0],
            "own_contact": h.get("contact") or "",
            "team": (tmap.get(h["id"]) or {}).get("name") or "", "team_id": h.get("team_id"),
            "team_via": (tmap.get(h["id"]) or {}).get("via") or "",
            "inventory_no": h.get("inventory_no") or "", "supplier": h.get("supplier") or "",
            "purchase_date": h.get("purchase_date") or "",
            "warranty_until": warranty,
            "warranty_days": (date.fromisoformat(warranty) - today).days if DATE_RE.match(warranty) else None,
            "agent_version": h.get("agent_version") or "",
            "status": STATUS_LABEL.get(host_status(h, settings.offline_after), ""),
            "first_seen": _date(h.get("first_seen")), "last_seen": _date(h.get("last_seen")),
            "baseline_score": h.get("baseline_score") if h.get("baseline_score") is not None else "",
            "vuln_count": h.get("vuln_count") or 0, "outdated_apps": h.get("outdated_apps") or 0,
        }
        if q and q.lower() not in " ".join([str(row[k]) for k, _ in COLUMNS] + [dates.day(row[k]) for k in DATES]).lower():
            continue
        out.append(row)
    return sorted(out, key=lambda r: (r["role"] != "Server", r["hostname"].lower()))


def summary(items: list[dict]) -> dict:
    def count(key):
        c: dict = {}
        for r in items:
            c[r[key] or "–"] = c.get(r[key] or "–", 0) + 1
        return sorted(c.items(), key=lambda x: (-x[1], x[0]))
    return {
        "total": len(items), "by_role": count("role"), "by_kind": count("kind"), "by_os": count("os"),
        "by_model": count("model")[:10],
        "warranty_soon": [r for r in items if r["warranty_days"] is not None and r["warranty_days"] <= 90],
        "eol_soon": [r for r in items if r["eol_days"] is not None and r["eol_days"] <= 180],
        "no_inventory_no": sum(1 for r in items if not r["inventory_no"]),
        "no_serial": sum(1 for r in items if not r["serial"] and r["kind"] in ("physisch", "Mac")),
    }


def suppliers(db: Database) -> list[str]:
    """Schon eingetragene Händler – als Vorschläge im Formular, damit einer nicht in drei Schreibweisen dasteht."""
    return [r["supplier"] for r in db.query("SELECT DISTINCT supplier FROM hosts WHERE supplier != '' ORDER BY supplier")]


def to_csv(items: list[dict], german_dates: bool = False) -> bytes:
    """german_dates: TT.MM.JJJJ für Excel; sonst JJJJ-MM-TT für Programme (Snipe-IT, GLPI, Skripte)."""
    buf = io.StringIO()
    w = csv.writer(buf, delimiter=";")
    w.writerow([label for _, label in COLUMNS])
    for r in items:
        w.writerow([dates.day(r[k]) if german_dates and k in DATES else r[k] for k, _ in COLUMNS])
    return ("﻿" + buf.getvalue()).encode("utf-8")           # BOM: Excel erkennt UTF-8


def set_asset(db: Database, host_id: str, data: dict, user: str) -> dict:
    """Von Hand gepflegte Felder: inventory_no, supplier (Händler), purchase_date, warranty_until (TT.MM.JJJJ oder JJJJ-MM-TT), location, contact,
    team (Name oder ID, leer = keins)."""
    h = db.one("SELECT id, hostname, inventory_no, supplier, purchase_date, warranty_until, location, contact "
               "FROM hosts WHERE id = ?", (host_id,))
    if not h:
        raise ValueError("Host nicht gefunden")
    new = {k: h[k] or "" for k in ("inventory_no", "supplier", "purchase_date", "warranty_until", "location", "contact")}
    for k in new:
        if k in data:
            v = str(data[k] or "").strip()[:200]
            if k in ("purchase_date", "warranty_until") and v:
                v = dates.parse_day(v)
            new[k] = v
    if "team" in data:
        t = teams.get_team(db, data["team"]) if data["team"] else None
        if data["team"] and not t:
            raise ValueError("Team gibt es nicht")
        db.execute("UPDATE hosts SET team_id = ? WHERE id = ?", (t["id"] if t else None, host_id))
        new_team = {"team": t["name"] if t else ""}
    else:
        new_team = {}
    db.execute("UPDATE hosts SET inventory_no = ?, supplier = ?, purchase_date = ?, warranty_until = ?, location = ?, "
               "contact = ? WHERE id = ?", (*new.values(), host_id))
    db.audit(user, "host.asset", f"{h['hostname']}: " + ", ".join(f"{k}={dates.day(v)}" for k, v in {**new, **new_team}.items() if v)[:200])
    return {**new, **new_team}


IMPORT_FIELDS = {"name": "hostname", "hostname": "hostname", "seriennummer": "serial", "serial": "serial",
                 "inventarnummer": "inventory_no", "inventory_no": "inventory_no", "anschaffung": "purchase_date",
                 "purchase_date": "purchase_date", "garantie bis": "warranty_until", "warranty_until": "warranty_until",
                 "standort": "location", "location": "location", "ansprechpartner": "contact", "contact": "contact",
                 "händler": "supplier", "haendler": "supplier", "lieferant": "supplier", "supplier": "supplier",
                 # Kopfzeilen der englischen Oberfläche bzw. des englischen Exports
                 "serial number": "serial", "inventory number": "inventory_no", "purchase": "purchase_date",
                 "warranty until": "warranty_until"}


def import_csv(db: Database, text: str, user: str) -> dict:
    """CSV (Semikolon oder Komma) mit Kopfzeile, z. B. „Name;Inventarnummer;Anschaffung;Garantie bis;Standort“.
    Zugeordnet wird über den Namen oder die Seriennummer. Leere Zellen ändern nichts."""
    text = text.lstrip("﻿")
    first = text.splitlines()[0] if text.strip() else ""
    reader = csv.reader(io.StringIO(text), delimiter=";" if first.count(";") >= first.count(",") else ",")
    head = [IMPORT_FIELDS.get(c.strip().lower(), "") for c in next(reader, [])]
    if "hostname" not in head and "serial" not in head:
        raise ValueError("Kopfzeile braucht eine Spalte „Name“ oder „Seriennummer“")
    by_name = {h["hostname"].lower(): h["id"] for h in db.query("SELECT id, hostname FROM hosts")}
    by_serial = {}
    for h in db.query("SELECT id, facts_json FROM hosts"):
        try:
            f = json.loads(h["facts_json"] or "{}")
        except ValueError:
            continue
        s = ((f.get("hardware") or {}).get("serial") or (f.get("macos") or {}).get("serial") or "").strip().lower()
        if s:
            by_serial[s] = h["id"]
    default_contact = {hid: (t.get("contact") or "").strip() for hid, t in teams.team_map(db).items()}
    done, missing, errors = 0, [], []
    for n, row in enumerate(reader, start=2):
        rec = {head[i]: v.strip() for i, v in enumerate(row) if i < len(head) and head[i] and v.strip()}
        if not rec:
            continue
        hid = by_name.get(rec.get("hostname", "").lower()) or by_serial.get(rec.get("serial", "").lower())
        if not hid:
            missing.append(rec.get("hostname") or rec.get("serial") or f"Zeile {n}")
            continue
        try:
            if rec.get("contact") and rec["contact"] == default_contact.get(hid):
                del rec["contact"]            # aus dem Export: Vorgabe des Teams, nicht als eigenen Wert festschreiben
            set_asset(db, hid, {k: v for k, v in rec.items() if k not in ("hostname", "serial")}, user)
            done += 1
        except ValueError as e:
            errors.append(f"Zeile {n}: {e}")
    return {"updated": done, "not_found": missing[:50], "errors": errors[:50]}
