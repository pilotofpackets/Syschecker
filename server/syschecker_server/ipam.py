"""IPAM-Anbindung: Netze und vergebene Adressen aus NetBox oder der eigenen Intranet-API.

Wozu:
- **Netzwerk-Seite:** Zu jeder Adresse, die die Agents melden, steht der Name aus dem IPAM (Rückwärtsauflösung). Adressen
  in einem IPAM-Netz, die dort fehlen oder unter einem anderen Namen stehen, sind markiert. Ein eigener Reiter zeigt alle
  Netze aus dem IPAM mit VLAN, Gateway und Belegung.
- **Bauplan:** Statt IP, Maske und Gateway einzutippen, wählt man das Netz aus dem IPAM; syschecker trägt Maske und
  Gateway ein und schlägt die nächste freie Adresse vor (frei im IPAM *und* in syschecker). Serien überspringen
  Adressen, die im IPAM schon vergeben sind.
- **Vor dem Erstellen einer Proxmox-VM:** Steht die Adresse im IPAM schon unter einem anderen Namen, bricht die
  Vorab-Prüfung ab – es entsteht keine VM. Ist „im IPAM eintragen“ gewählt, trägt syschecker die Adresse mit
  Hostname, MAC und Bauplan ein (als Aufgabe unter *Jobs*). Gelöscht wird im IPAM nie etwas.

Anbindungen:
- **NetBox** (``/api/ipam/prefixes/``, ``/api/ipam/ip-addresses/``, ``…/available-ips/``) mit API-Token – klassisch
  (``Authorization: Token …``) oder ab NetBox 4.5 ``nbt_…`` (``Authorization: Bearer …``). Gateway: Custom Field
  ``gateway`` am Prefix oder eine Adresse mit der Rolle VIP/Anycast/HSRP/VRRP/CARP/GLBP bzw. dem Tag ``gateway``.
- **Intranet-API** (``/api/v1/ip-networks``, ``/api/v1/ip-entries``) mit dem API-Schlüssel eines Dienstkontos
  (``X-API-Key: tik_…``). Gateway und VLAN kommen aus dem Netz.

Netze und Adressen werden regelmäßig (Standard alle 15 Minuten) und auf Knopfdruck abgeglichen und als Stand
gespeichert – die Seiten laden so ohne Wartezeit. Freie Adressen und die Prüfung vor dem Erstellen fragen das IPAM
jedes Mal frisch.
"""

from __future__ import annotations

import ipaddress
import json
import logging
import re
import threading
import time
import urllib.parse

from . import tasks
from .db import Database

log = logging.getLogger("syschecker.ipam")
PROVIDERS = {"netbox": "NetBox", "intranet": "Intranet-API"}
DEFAULTS = {"enabled": False, "provider": "netbox", "url": "", "token": "", "fingerprint": "", "register": True,
            "interval_minutes": 15}
SECRETS = ("token",)
MAX_ADDRESSES = 50000
PAGE = 1000
GATEWAY_ROLES = {"vip", "anycast", "hsrp", "vrrp", "carp", "glbp"}
_lock = threading.Lock()
_last = {"run": 0.0}


class IpamError(Exception):
    pass


class IpamConflict(IpamError):
    """Die Adresse steht im IPAM unter einem anderen Namen."""


# --------------------------------------------------------------------------
# Einstellungen
# --------------------------------------------------------------------------

def config(db: Database) -> dict:
    cfg = dict(DEFAULTS)
    try:
        stored = json.loads(db.get_setting("ipam_config") or "{}")
    except ValueError:
        stored = {}
    cfg.update({k: v for k, v in stored.items() if k in DEFAULTS})
    return cfg


def configured(cfg: dict) -> bool:
    return bool(cfg.get("enabled") and cfg.get("url") and cfg.get("token"))


def masked(cfg: dict) -> dict:
    out = dict(cfg)
    for k in SECRETS:
        out[k + "_set"] = bool(out.pop(k, ""))
    return out


def _bool(value) -> bool:
    return bool(value) and str(value).lower() not in ("0", "false", "no", "off")


def save_config(db: Database, data: dict, user: str) -> dict:
    """Teiländerung wie config(); ``token`` leer = unverändert, ``token_clear`` löscht."""
    cfg = config(db)
    if "provider" in data:
        if data["provider"] not in PROVIDERS:
            raise ValueError("IPAM: Anbindung netbox oder intranet wählen")
        cfg["provider"] = data["provider"]
    for key in ("enabled", "register"):
        if key in data:
            cfg[key] = _bool(data[key])
    if "url" in data:
        url = str(data["url"] or "").strip().rstrip("/")
        if url and not re.match(r"^https?://[^/\s]+", url):
            raise ValueError("IPAM: Adresse mit https:// (oder http:// im eigenen Netz) angeben")
        cfg["url"] = url
    if str(data.get("token") or ""):
        cfg["token"] = str(data["token"]).strip()
    if _bool(data.get("token_clear")):
        cfg["token"] = ""
    if "fingerprint" in data:
        fp = str(data["fingerprint"] or "").replace(":", "").replace(" ", "").upper()
        if fp and not re.match(r"^[0-9A-F]{64}$", fp):
            raise ValueError("IPAM: Fingerprint = SHA-256 des Zertifikats (64 Hex-Zeichen)")
        cfg["fingerprint"] = fp
    if "interval_minutes" in data:
        try:
            cfg["interval_minutes"] = max(5, min(int(data["interval_minutes"]), 1440))
        except (TypeError, ValueError):
            raise ValueError("IPAM: Abgleich in Minuten als Zahl angeben") from None
    if cfg["enabled"] and not (cfg["url"] and cfg["token"]):
        raise ValueError("IPAM: Adresse und API-Token eintragen" if cfg["provider"] == "netbox" else
                         "IPAM: Adresse und API-Schlüssel eintragen")
    db.set_setting("ipam_config", json.dumps(cfg))
    if not cfg["enabled"]:
        db.set_setting("ipam_snapshot", "")          # kein veralteter Stand auf den Seiten
    db.audit(user, "settings.ipam", f"{PROVIDERS[cfg['provider']]} {cfg['url'] or '–'}"
                                    + (" (abgefragt" if cfg["enabled"] else " (ausgeschaltet")
                                    + (", Adressen eintragen)" if cfg["register"] else ")"))
    return cfg


# --------------------------------------------------------------------------
# Anbindungen
# --------------------------------------------------------------------------

def _request(cfg: dict, url: str, method: str = "GET", body: dict | None = None, headers: dict | None = None):
    from .discovery import DiscoveryError, _request as http
    try:
        return http(url, method, body, headers, cfg.get("fingerprint") or "", timeout=20)
    except DiscoveryError as e:
        raise IpamError(str(e)) from None


def _net(prefix: str):
    try:
        return ipaddress.IPv4Network(prefix, strict=False)
    except ValueError:
        return None


class NetBox:
    def __init__(self, cfg: dict):
        self.cfg = cfg
        base = cfg["url"].rstrip("/")
        self.base = base if base.endswith("/api") else base + "/api"
        tok = cfg["token"]
        self.headers = {"Authorization": ("Bearer " if tok.startswith("nbt_") else "Token ") + tok}

    def _get(self, path: str):
        return _request(self.cfg, self.base + path, headers=self.headers)

    def _all(self, path: str, limit: int = MAX_ADDRESSES) -> list[dict]:
        out: list[dict] = []
        sep = "&" if "?" in path else "?"
        while len(out) < limit:
            page = self._get(f"{path}{sep}limit={PAGE}&offset={len(out)}") or {}
            items = page.get("results") if isinstance(page, dict) else None
            if not isinstance(items, list):
                raise IpamError("NetBox: unerwartete Antwort (results fehlt) – Adresse prüfen")
            out += items
            if len(items) < PAGE or len(out) >= int(page.get("count") or 0):
                break
        return out[:limit]

    def test(self) -> str:
        st = self._get("/status/")
        return f"NetBox {(st or {}).get('netbox-version', '?')}" if isinstance(st, dict) else "NetBox"

    def snapshot(self) -> list[dict]:
        nets = []
        for p in self._all("/ipam/prefixes/?family=4"):
            status = ((p.get("status") or {}).get("value") or "") if isinstance(p.get("status"), dict) else ""
            if status == "container" or not _net(p.get("prefix") or ""):
                continue
            vlan = p.get("vlan") or {}
            scope = p.get("scope") or p.get("site") or {}
            cf = p.get("custom_fields") or {}
            gw = next((str(cf[k]).split("/")[0] for k in ("gateway", "default_gateway", "gw") if cf.get(k)), "")
            nets.append({"id": str(p["id"]), "prefix": str(_net(p["prefix"])), "name": p.get("description") or
                         str(_net(p["prefix"])), "vlan": vlan.get("vid"), "vlan_name": vlan.get("name") or "",
                         "gateway": gw, "site": (scope or {}).get("name") or "" if isinstance(scope, dict) else "",
                         "reserved": status == "reserved", "vrf": (p.get("vrf") or {}).get("id"), "addresses": []})
        for a in self._all("/ipam/ip-addresses/?family=4"):
            try:
                iface = ipaddress.IPv4Interface(a.get("address") or "")
            except ValueError:
                continue
            obj = a.get("assigned_object") or {}
            owner = (obj.get("device") or obj.get("virtual_machine") or {}).get("name") or ""
            entry = {"ip": str(iface.ip), "name": a.get("dns_name") or owner or "", "description": a.get("description")
                     or "", "mac": ""}
            net = _most_specific(nets, iface.ip)
            if not net:
                continue
            net["addresses"].append(entry)
            role = (a.get("role") or {}).get("value") if isinstance(a.get("role"), dict) else ""
            tags = {t.get("slug") for t in a.get("tags") or [] if isinstance(t, dict)}
            if not net["gateway"] and (role in GATEWAY_ROLES or "gateway" in tags):
                net["gateway"] = entry["ip"]
        return nets

    def free(self, net: dict, count: int, exclude: set[str]) -> list[str]:
        items = self._get(f"/ipam/prefixes/{urllib.parse.quote(net['id'])}/available-ips/?limit={count + 256}") or []
        out = []
        for i in items if isinstance(items, list) else []:
            ip = str(i.get("address") or "").split("/")[0]
            if ip and ip not in exclude and ip != net.get("gateway"):
                out.append(ip)
            if len(out) >= count:
                break
        return out

    def find(self, ip: str) -> list[dict]:
        page = self._get(f"/ipam/ip-addresses/?address={urllib.parse.quote(ip)}") or {}
        out = []
        for a in page.get("results") or []:
            obj = a.get("assigned_object") or {}
            owner = (obj.get("device") or obj.get("virtual_machine") or {}).get("name") or ""
            out.append({"ip": ip, "name": a.get("dns_name") or owner or "", "description": a.get("description") or ""})
        return out

    def create(self, net: dict, ip: str, name: str, description: str, mac: str) -> None:
        body = {"address": f"{ip}/{_net(net['prefix']).prefixlen}", "status": "active", "dns_name": name,
                "description": (description + (f" · MAC {mac}" if mac else ""))[:200]}
        if net.get("vrf"):
            body["vrf"] = net["vrf"]
        _request(self.cfg, self.base + "/ipam/ip-addresses/", "POST", body, self.headers)


class Intranet:
    def __init__(self, cfg: dict):
        self.cfg = cfg
        base = cfg["url"].rstrip("/")
        self.base = base if base.endswith("/api/v1") else base + "/api/v1"
        self.headers = {"X-API-Key": cfg["token"]}

    def _get(self, path: str):
        res = _request(self.cfg, self.base + path, headers=self.headers)
        data = res.get("data") if isinstance(res, dict) else None
        if data is None:
            raise IpamError("Intranet-API: unerwartete Antwort (data fehlt) – Adresse prüfen")
        return data

    def test(self) -> str:
        res = _request(self.cfg, self.base + "/health", headers=self.headers)
        self._get("/ip-networks?limit=1")             # prüft auch Schlüssel und Recht
        return "Intranet-API " + str((res or {}).get("status") or "ok")

    @staticmethod
    def _network(n: dict) -> dict | None:
        net = _net(f"{n.get('subnet_ip')}/{n.get('subnet_mask')}")
        if not net:
            return None
        gw = str(n.get("gateway_address") or "")
        return {"id": str(n.get("id") or n.get("ip_networks_id")), "prefix": str(net),
                "name": n.get("network_name") or str(net), "vlan": n.get("vlan_number"),
                "vlan_name": n.get("vlan_name") or "", "gateway": "" if gw in ("", "0.0.0.0") else gw,
                "site": " · ".join(x for x in (n.get("building_name"), n.get("area_name")) if x),
                "reserved": bool(n.get("reserved")), "addresses": []}

    @staticmethod
    def _entry(e: dict) -> dict:
        return {"ip": str(e.get("ip_address") or ""), "name": e.get("device_name") or "",
                "description": e.get("description") or "", "mac": e.get("mac_address") or ""}

    def snapshot(self) -> list[dict]:
        nets = [n for n in (self._network(x) for x in self._get("/ip-networks")) if n]
        by_id = {n["id"]: n for n in nets}
        for e in self._get("/ip-entries")[:MAX_ADDRESSES]:
            net = by_id.get(str(e.get("fk_ip_networks_id")))
            if net and e.get("ip_address"):
                net["addresses"].append(self._entry(e))
        return nets

    def free(self, net: dict, count: int, exclude: set[str]) -> list[str]:
        used = {str(e.get("ip_address")) for e in
                self._get(f"/ip-entries?filter[network]={urllib.parse.quote(net['id'])}")}
        out = []
        for ip in _net(net["prefix"]).hosts():
            s = str(ip)
            if s not in used and s not in exclude and s != net.get("gateway"):
                out.append(s)
                if len(out) >= count:
                    break
        return out

    def find(self, ip: str) -> list[dict]:
        return [self._entry(e) for e in self._get(f"/ip-entries?q={urllib.parse.quote(ip)}")
                if str(e.get("ip_address")) == ip]

    def create(self, net: dict, ip: str, name: str, description: str, mac: str) -> None:
        body = {"ip_address": ip, "fk_ip_networks_id": int(net["id"]), "device_name": name,
                "description": description[:150]}
        if mac:
            body["mac_address"] = mac
        _request(self.cfg, self.base + "/ip-entries", "POST", body, self.headers)


def provider(cfg: dict):
    if not configured(cfg):
        raise IpamError("IPAM ist nicht eingerichtet (Verwaltung → IPAM)")
    return NetBox(cfg) if cfg["provider"] == "netbox" else Intranet(cfg)


def _most_specific(nets: list[dict], ip) -> dict | None:
    best = None
    for n in nets:
        net = _net(n["prefix"])
        if net and ip in net and (best is None or net.prefixlen > _net(best["prefix"]).prefixlen):
            best = n
    return best


# --------------------------------------------------------------------------
# Stand (Abgleich)
# --------------------------------------------------------------------------

def snapshot(db: Database) -> dict:
    """Letzter Abgleich: {"fetched_at", "error", "networks": [...]} – leer, wenn nicht eingerichtet."""
    if not configured(config(db)):
        return {}
    try:
        return json.loads(db.get_setting("ipam_snapshot") or "{}") or {}
    except ValueError:
        return {}


def sync(db: Database, by: str = "", manual: bool = False) -> dict:
    """Netze und Adressen holen und speichern. Von Hand (``manual``) als Aufgabe unter Jobs."""
    cfg = config(db)
    prov = provider(cfg)
    tid = tasks.start(db, "ipam_sync", f"IPAM abgleichen ({PROVIDERS[cfg['provider']]})", by,
                      target=cfg["url"], target_url="/network#ipam") if manual else None
    old = snapshot(db)
    try:
        nets = prov.snapshot()
    except IpamError as e:
        old.update(error=str(e)[:300], failed_at=int(time.time()))
        db.set_setting("ipam_snapshot", json.dumps(old))
        tasks.log_line(db, tid, f"Fehler: {e}")
        tasks.finish(db, tid, False, str(e)[:300])
        raise
    nets.sort(key=lambda n: (int(_net(n["prefix"]).network_address), _net(n["prefix"]).prefixlen))
    snap = {"fetched_at": int(time.time()), "error": "", "provider": cfg["provider"], "networks": nets}
    db.set_setting("ipam_snapshot", json.dumps(snap))
    count = sum(len(n["addresses"]) for n in nets)
    msg = f"{len(nets)} Netze, {count} Adressen"
    tasks.log_line(db, tid, f"{PROVIDERS[cfg['provider']]} {cfg['url']}: {msg}")
    tasks.finish(db, tid, True, msg)
    return {"networks": len(nets), "addresses": count, "fetched_at": snap["fetched_at"]}


def scheduled_task(db: Database):
    def tick(now_ts: float) -> None:
        cfg = config(db)
        if not configured(cfg) or now_ts - _last["run"] < cfg["interval_minutes"] * 60:
            return
        _last["run"] = now_ts

        def go():
            if not _lock.acquire(blocking=False):
                return
            try:
                sync(db)
            except IpamError as e:
                log.warning("IPAM-Abgleich: %s", e)
            except Exception:  # noqa: BLE001
                log.exception("IPAM-Abgleich")
            finally:
                _lock.release()
        threading.Thread(target=go, name="ipam", daemon=True).start()
    return tick


def networks(db: Database) -> list[dict]:
    return snapshot(db).get("networks") or []


def network(db: Database, network_id: str) -> dict | None:
    return next((n for n in networks(db) if n["id"] == str(network_id)), None)


def network_label(n: dict) -> str:
    parts = [n["name"], n["prefix"]] if n["name"] != n["prefix"] else [n["prefix"]]
    if n.get("vlan"):
        parts.append(f"VLAN {n['vlan']}")
    return " · ".join(parts)


def used_ips(db: Database) -> set[str]:
    return {a["ip"] for n in networks(db) for a in n["addresses"]}


def lookup(db: Database) -> dict[str, dict]:
    """IP -> {"name", "description", "network", "network_id"} aus dem letzten Abgleich (Rückwärtsauflösung)."""
    out = {}
    for n in networks(db):
        for a in n["addresses"]:
            out[a["ip"]] = {"name": a["name"], "description": a["description"], "network": n["name"],
                            "network_id": n["id"]}
    return out


def network_of(db: Database, ip: str) -> dict | None:
    try:
        addr = ipaddress.IPv4Address(str(ip).split("/")[0])
    except ValueError:
        return None
    return _most_specific(networks(db), addr)


def short(name: str) -> str:
    return str(name or "").strip().lower().rstrip(".").split(".")[0]


# --------------------------------------------------------------------------
# Freie Adressen, Prüfen und Eintragen
# --------------------------------------------------------------------------

def free_ips(db: Database, network_id: str, count: int = 1) -> dict:
    """Nächste freie Adressen eines Netzes – frisch aus dem IPAM, ohne die in syschecker belegten (Hosts, Baupläne)."""
    from .series import taken_ips
    cfg = config(db)
    net = network(db, network_id)
    if not net:
        raise IpamError("Netz nicht im IPAM-Stand – erst abgleichen")
    count = max(1, min(int(count or 1), 256))
    ips = provider(cfg).free(net, count, taken_ips(db, with_ipam=False))
    return {"network": net["id"], "prefix": net["prefix"], "prefixlen": _net(net["prefix"]).prefixlen,
            "gateway": net["gateway"], "vlan": net.get("vlan"), "ips": ips}


def _plan_ip(plan: dict) -> str:
    v4 = (plan.get("network") or {}).get("ipv4") or {}
    return str(v4.get("address") or "").split("/")[0] if v4.get("mode") == "static" else ""


def register(db: Database, plan: dict, plan_id: int | None = None, by: str = "", note=None) -> str:
    """Adresse eines Bauplans im IPAM prüfen und eintragen. Steht sie dort unter einem anderen Namen: IpamError
    (nichts wird geändert). Gleicher Name: schon eingetragen. Als Aufgabe unter Jobs."""
    cfg = config(db)
    ip, host = _plan_ip(plan), plan.get("hostname") or ""
    if not ip:
        raise IpamError("Bauplan ohne feste IPv4-Adresse – nichts einzutragen")
    prov = provider(cfg)
    ref = (plan.get("network") or {}).get("ipam") or {}
    net = network(db, ref.get("network_id")) if ref.get("network_id") else None
    net = net or network_of(db, ip)
    if not net:
        raise IpamError(f"{ip} liegt in keinem Netz aus dem IPAM")
    tid = tasks.start(db, "ipam_register", f"IPAM: {ip} für {host} eintragen", by, target=host,
                      target_url=f"/plans/{plan_id}" if plan_id else "/network#ipam")
    try:
        found = prov.find(ip)
        other = [f for f in found if short(f["name"]) != short(host)]
        if other:
            raise IpamConflict(f"{ip} ist im IPAM schon vergeben an „{other[0]['name'] or other[0]['description'] or '?'}“")
        if found:
            msg = f"{ip} steht im IPAM schon als {host} ({net['name']})"
        else:
            desc = f"syschecker: Bauplan #{plan_id}" if plan_id else "syschecker"
            prov.create(net, ip, host, desc, plan.get("mac") or "")
            msg = f"{ip} im IPAM als {host} eingetragen ({net['name']})"
        tasks.log_line(db, tid, msg)
        tasks.finish(db, tid, True, msg)
    except IpamError as e:
        tasks.log_line(db, tid, f"Fehler: {e}")
        tasks.finish(db, tid, False, str(e)[:300])
        raise
    if note:
        note(msg)
    try:
        sync(db)                                       # neuer Eintrag gleich auf der Netzwerk-Seite
    except IpamError:
        pass
    return msg


def before_build(db: Database, plan_id: int, plan: dict, note) -> None:
    """Vor dem Klonen einer VM: Konflikt im IPAM → IpamError (keine VM). Mit „im IPAM eintragen“ wird eingetragen.
    Ist das IPAM nicht erreichbar, nur ein Hinweis – Bereitstellungen hängen nicht am IPAM."""
    cfg = config(db)
    ip = _plan_ip(plan)
    if not configured(cfg) or not ip:
        return
    ref = (plan.get("network") or {}).get("ipam") or {}
    try:
        if ref.get("register"):
            register(db, plan, plan_id, "syschecker", note)
            return
        found = provider(cfg).find(ip)
    except IpamConflict:
        raise
    except IpamError as e:
        note(f"Hinweis: IPAM nicht erreichbar oder ohne Netz für {ip} ({e}) – VM wird trotzdem erstellt")
        return
    other = [f for f in found if short(f["name"]) != short(plan.get("hostname"))]
    if other:
        raise IpamConflict(f"{ip} ist im IPAM schon vergeben an „{other[0]['name'] or other[0]['description'] or '?'}“")
    if not found:
        note(f"Hinweis: {ip} ist im IPAM noch nicht eingetragen")


# --------------------------------------------------------------------------
# Netzwerk-Seite
# --------------------------------------------------------------------------

def annotate(db: Database, rows: list[dict], subnets: list[dict]) -> list[dict]:
    """Adressen der Agents mit dem IPAM abgleichen (in place) und die IPAM-Netze mit Belegung liefern."""
    nets = networks(db)
    if not nets:
        return []
    names = lookup(db)
    seen: dict[str, list] = {n["id"]: [] for n in nets}
    for r in rows:
        if ":" in str(r.get("address") or ""):
            continue
        hit = names.get(r["address"])
        net = network_of(db, r["address"]) if not hit else network(db, hit["network_id"])
        if hit:
            r["ipam_name"] = hit["name"] or hit["description"]
            r["ipam_state"] = "ok" if not hit["name"] or short(hit["name"]) == short(r["hostname"]) else "name"
        elif net and not r.get("virtual"):
            r["ipam_state"] = "missing"
        if net:
            seen[net["id"]].append(r)
    for s in subnets:
        n = _net(s["network"])
        s["ipam"] = next((x for x in nets if n and _net(x["prefix"]) == n), None)
    out = []
    for n in nets:
        net = _net(n["prefix"])
        size = net.num_addresses - (2 if net.prefixlen < 31 else 0)
        missing = sorted({r["address"] for r in seen[n["id"]] if r.get("ipam_state") == "missing"},
                         key=lambda a: int(ipaddress.IPv4Address(a)))
        out.append({**{k: v for k, v in n.items() if k != "addresses"}, "label": network_label(n), "size": size,
                    "registered": len(n["addresses"]), "seen": len({r["address"] for r in seen[n["id"]]}),
                    "missing": missing, "pct": round(len(n["addresses"]) / size * 100, 1) if size else 0})
    return out
