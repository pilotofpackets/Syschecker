"""VM-Vorlagen (Katalog): vordefinierte Größen und Templates, die per Weboberfläche oder API bestellt werden."""

from __future__ import annotations

import json
import re

from . import hostplan, proxmox
from .db import Database, now

NAME_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{1,62}$")
MANAGED_MODES = {"both": "mit oder ohne Agent", "managed": "nur mit Agent", "unmanaged": "nur ohne Agent (fremd)"}
DEFAULTS = {"cluster": None, "node": "", "template": 0, "cores": 2, "memory": 2048, "disk": "20G", "bridge": "",
            "storage": "", "profile": "", "managed": "both", "max_cores": 8, "max_memory": 16384, "max_disk": 200,
            "vlans": "", "packages": []}    # erlaubte VLANs für Bestellungen: "" = keins (ungetaggt), "*" = alle, "30,40-49"


def parse_vlans(spec: str) -> set | None:
    """'' -> leere Menge (kein VLAN erlaubt), '*' -> None (alle), '30, 40-49' -> {30, 40, …, 49}."""
    spec = (spec or "").replace(" ", "")
    if spec == "*":
        return None
    out = set()
    for part in filter(None, spec.split(",")):
        a, _, b = part.partition("-")
        if not a.isdigit() or (b and not b.isdigit()):
            raise ValueError(f"VLANs: „{part}“ ist keine Zahl oder kein Bereich")
        lo, hi = int(a), int(b or a)
        if not 1 <= lo <= hi <= 4094:
            raise ValueError(f"VLANs: „{part}“ liegt nicht zwischen 1 und 4094")
        out.update(range(lo, hi + 1))
    return out


def _row(r: dict) -> dict:
    cfg = dict(DEFAULTS)
    cfg.update(json.loads(r.pop("config_json") or "{}"))
    r.update(cfg)
    return r


def list_templates(db: Database, enabled_only: bool = False) -> list[dict]:
    sql = "SELECT * FROM vm_templates" + (" WHERE enabled = 1" if enabled_only else "") + " ORDER BY title"
    return [_row(r) for r in db.query(sql)]


def get_template(db: Database, name_or_id) -> dict | None:
    col = "id" if str(name_or_id).isdigit() else "name"
    r = db.one(f"SELECT * FROM vm_templates WHERE {col} = ?", (name_or_id,))
    return _row(r) if r else None


def clean(db: Database, form: dict) -> dict:
    name = (form.get("name") or "").strip().lower()
    if not NAME_RE.match(name):
        raise ValueError("Kennung: Kleinbuchstaben, Ziffern, . _ - (z. B. ubuntu-24.04-klein)")
    title = (form.get("title") or "").strip()[:100] or name
    try:
        cluster = int(form.get("cluster") or 0) or None
        cfg = {"cluster": cluster, "node": (form.get("node") or "").strip(), "template": int(form.get("template") or 0),
               "cores": int(form.get("cores") or 2), "memory": int(form.get("memory") or 2048),
               "disk": (str(form.get("disk") or "20G")).strip().upper(), "bridge": (form.get("bridge") or "").strip(),
               "storage": (form.get("storage") or "").strip(), "profile": (form.get("profile") or "").strip(),
               "managed": form.get("managed") if form.get("managed") in MANAGED_MODES else "both",
               "max_cores": int(form.get("max_cores") or 8), "max_memory": int(form.get("max_memory") or 16384),
               "max_disk": int(form.get("max_disk") or 200),
               "vlans": (form.get("vlans") or "").replace(" ", "")[:500]}
    except ValueError:
        raise ValueError("Zahlenfelder prüfen")
    parse_vlans(cfg["vlans"])
    if not proxmox.get_cluster(db, cluster):
        raise ValueError("Proxmox-Umgebung wählen")
    if not cfg["template"]:
        raise ValueError("Template (VMID) angeben")
    if cfg["profile"] and not db.get_profile(cfg["profile"]):
        raise ValueError("Profil existiert nicht")
    if not re.match(r"^\d+[GM]$", cfg["disk"]):
        raise ValueError("Festplatte wie 20G angeben")
    if cfg["cores"] > cfg["max_cores"] or cfg["memory"] > cfg["max_memory"] or _gb(cfg["disk"]) > cfg["max_disk"]:
        raise ValueError("Standardgröße liegt über den Grenzen")
    return {"name": name, "title": title, "description": (form.get("description") or "").strip()[:500],
            "enabled": 1 if form.get("enabled", "1") not in ("0", "", None) else 0, "config": cfg}


def save(db: Database, data: dict, tid: int | None = None) -> int:
    if tid:
        db.execute("UPDATE vm_templates SET name = ?, title = ?, description = ?, enabled = ?, config_json = ? "
                   "WHERE id = ?", (data["name"], data["title"], data["description"], data["enabled"],
                                    json.dumps(data["config"]), tid))
        return tid
    cur = db.execute("INSERT INTO vm_templates(name, title, description, enabled, config_json, created_at) "
                     "VALUES(?, ?, ?, ?, ?, ?)", (data["name"], data["title"], data["description"], data["enabled"],
                                                  json.dumps(data["config"]), now()))
    return int(cur.lastrowid)


class NameTaken(ValueError):
    pass


def save_form(db: Database, form: dict, packages: list, tid: int | None = None) -> dict:
    """Vorlage prüfen und speichern (Weboberfläche und API). ValueError bei ungültigen Eingaben oder Paketen,
    NameTaken, wenn die Kennung schon eine andere Vorlage hat. Liefert die gespeicherten Daten samt id."""
    data = clean(db, form)
    from . import pkgcatalog
    data["config"]["packages"] = list(dict.fromkeys(p for p in packages if p))
    pkgcatalog.check(db, data["config"]["packages"], "VM-Vorlage")
    other = get_template(db, data["name"])
    if other and other["id"] != tid:
        raise NameTaken("Kennung bereits vergeben")
    data["id"] = save(db, data, tid)
    return data


def delete(db: Database, tid: int) -> None:
    db.execute("DELETE FROM vm_templates WHERE id = ?", (tid,))


def _gb(disk: str) -> float:
    n = int(disk[:-1])
    return n if disk.endswith("G") else n / 1024


def order_plan(tpl: dict, order: dict) -> dict:
    """Bestellung (API/Formular) + Vorlage -> normalisierter Bauplan (Methode Proxmox)."""
    managed = order.get("managed")
    if managed is None:
        managed = tpl["managed"] != "unmanaged"
    managed = bool(managed)
    if tpl["managed"] == "managed" and not managed:
        raise hostplan.PlanError(f"Vorlage {tpl['name']} erlaubt nur Maschinen mit Agent")
    if tpl["managed"] == "unmanaged" and managed:
        raise hostplan.PlanError(f"Vorlage {tpl['name']} erlaubt nur Maschinen ohne Agent")
    cores = int(order.get("cores") or tpl["cores"])
    memory = int(order.get("memory") or tpl["memory"])
    disk = str(order.get("disk") or tpl["disk"]).upper()
    if not re.match(r"^\d+[GM]$", disk):
        raise hostplan.PlanError("Festplatte wie 40G angeben")
    if cores > tpl["max_cores"] or memory > tpl["max_memory"] or _gb(disk) > tpl["max_disk"]:
        raise hostplan.PlanError(f"Größe über den Grenzen der Vorlage (max. {tpl['max_cores']} Kerne, "
                                 f"{tpl['max_memory']} MB RAM, {tpl['max_disk']} GB Platte)")
    plan = hostplan.normalize_plan({
        "hostname": order.get("hostname"), "profile": tpl["profile"], "method": "proxmox", "managed": managed,
        "network": order.get("network") or {}, "users": order.get("users") or [],
        "packages": list(dict.fromkeys(list(tpl.get("packages") or []) + list(order.get("packages") or []))),
        "ntp_servers": order.get("ntp_servers") or [],
        "proxmox": {"cluster": tpl["cluster"], "node": tpl["node"], "template": tpl["template"], "cores": cores,
                    "memory": memory, "disk": disk, "bridge": tpl["bridge"], "storage": tpl["storage"]},
    })
    vlan = (plan.get("network") or {}).get("vlan")
    allowed = parse_vlans(tpl.get("vlans") or "")
    if vlan and allowed is not None and int(vlan) not in allowed:
        raise hostplan.PlanError(f"VLAN {vlan} ist für Vorlage {tpl['name']} nicht freigegeben"
                                 + (f" (erlaubt: {tpl['vlans']})" if tpl.get("vlans") else " (nur ohne VLAN)"))
    return plan
