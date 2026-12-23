"""Serien-Baupläne: mehrere gleiche Maschinen aus einem Bauplan – fortlaufend nummeriert, IPs aus einem Bereich.

Hostname = Präfix + Name + laufende Nummer, z. B. ``lx`` + ``ws`` + ``01`` = ``lxws01`` (Linux-Webserver 01).
Das Präfix kommt aus dem Betriebssystem (Linux ``lx``, Windows ``win``) und ist änderbar. Die Nummer ist die nächste
nach der höchsten schon vergebenen (Baupläne, Hosts, VMs in Proxmox) – Lücken werden nicht aufgefüllt, damit ein
gelöschter Name nicht plötzlich eine andere Maschine bezeichnet. Mit ``start`` beginnt die Suche bei einer selbst
gewählten Nummer. Bei fester IPv4 gibt der Bauplan einen Bereich vor
(von … bis); jede Maschine bekommt die nächste freie Adresse daraus (frei = in keinem Bauplan, auf keinem Host und – mit
angebundenem IPAM – dort nicht vergeben).

Jeder Bauplan der Serie ist ein ganz normaler Bauplan; die Serie steht zusätzlich in ``plan["series"]``.
"""

from __future__ import annotations

import ipaddress
import json
import re

from .db import Database
from .hostplan import HOSTNAME_RE, PlanError
from .plural import count as pl_count

PREFIX_RE = re.compile(r"^[a-z0-9]{0,10}$")
NAME_RE = re.compile(r"^[a-z0-9]([a-z0-9-]{0,38}[a-z0-9])?$")
DEFAULT_PREFIX = {"linux": "lx", "windows": "win"}
MAX_COUNT = 50
METHODS = ("proxmox", "iso")                 # PXE braucht je Maschine eine eigene MAC, bestehende Hosts gibt es schon


def default_prefix(os_name: str) -> str:
    return DEFAULT_PREFIX.get(os_name or "linux", "lx")


def normalize(raw: dict | None, method: str = "proxmox", os_name: str = "linux") -> dict | None:
    """Angaben zur Serie prüfen -> {"prefix", "name", "digits", "count", "start", "ip_end"} oder None (keine Serie)."""
    if not raw or not raw.get("name"):
        return None
    if method not in METHODS:
        raise PlanError("Serie: nur für Proxmox-VMs und USB/ISO – bei PXE braucht jede Maschine ihre eigene MAC")
    prefix = str(raw.get("prefix") if raw.get("prefix") is not None else default_prefix(os_name)).strip().lower()
    name = str(raw.get("name") or "").strip().lower()
    if not PREFIX_RE.match(prefix):
        raise PlanError("Serie: Präfix nur Kleinbuchstaben und Ziffern (höchstens 10), z. B. lx")
    if not NAME_RE.match(name):
        raise PlanError("Serie: Name aus Kleinbuchstaben, Ziffern und Bindestrich, z. B. ws")
    try:
        digits = int(raw.get("digits") or 2)
        count = int(raw.get("count") or 1)
        start = int(raw.get("start") or 0)                   # 0 = nach der höchsten vorhandenen
    except (TypeError, ValueError):
        raise PlanError("Serie: Stellen, Anzahl und „Ab Nummer“ als Zahl angeben") from None
    if not 1 <= digits <= 4:
        raise PlanError("Serie: 1 bis 4 Stellen für die Nummer")
    if not 1 <= count <= MAX_COUNT:
        raise PlanError(f"Serie: 1 bis {MAX_COUNT} Maschinen auf einmal")
    if not 0 <= start < 10 ** digits:
        raise PlanError(f"Serie: „Ab Nummer“ von 1 bis {10 ** digits - 1} – für höhere Nummern mehr Stellen wählen")
    ip_end = str(raw.get("ip_end") or "").strip()
    if ip_end:
        try:
            ipaddress.IPv4Address(ip_end.split("/")[0])
        except ValueError:
            raise PlanError(f"Serie: „{ip_end}“ ist keine IPv4-Adresse (Ende des IP-Bereichs)") from None
        ip_end = ip_end.split("/")[0]
    return {"prefix": prefix, "name": name, "digits": digits, "count": count, "start": start, "ip_end": ip_end}


def hostname(series: dict, number: int) -> str:
    return f"{series['prefix']}{series['name']}{number:0{series['digits']}d}"


def _plans(db: Database) -> list[dict]:
    rows = db.query("SELECT hostname, status, plan_json FROM host_plans WHERE status != 'gelöscht'")
    for r in rows:
        r["plan"] = json.loads(r.pop("plan_json") or "{}")
    return rows


def taken_names(db: Database) -> set[str]:
    names = {r["hostname"].lower() for r in db.query("SELECT hostname FROM host_plans WHERE status != 'gelöscht'")}
    names |= {(r["hostname"] or "").lower() for r in db.query("SELECT hostname FROM hosts")}
    names |= {(r["name"] or "").lower() for r in db.query("SELECT name FROM proxmox_vms")}
    return {n for n in names if n}


def next_numbers(db: Database, series: dict, count: int | None = None) -> list[int]:
    """Die nächsten freien Nummern: ab ``start``, sonst nach der höchsten schon vergebenen der Serie (ohne Lücken
    aufzufüllen). Vergebene Nummern werden übersprungen."""
    count = count or series["count"]
    pat = re.compile(rf"^{re.escape(series['prefix'] + series['name'])}(\d+)$")
    taken = taken_names(db)
    used = [int(m.group(1)) for n in taken if (m := pat.match(n))]
    start = series.get("start") or (max(used) if used else 0) + 1
    out, n = [], start
    while len(out) < count:
        if n >= 10 ** series["digits"]:
            raise PlanError(f"Serie {series['prefix']}{series['name']}: mit {pl_count(series['digits'], 'Stelle|Stellen')} sind keine "
                            f"Nummern mehr frei – mehr Stellen wählen")
        if hostname(series, n) not in taken:
            out.append(n)
        n += 1
    for n in out:
        if not HOSTNAME_RE.match(hostname(series, n)):
            raise PlanError(f"Serie: „{hostname(series, n)}“ ist kein gültiger Hostname")
    return out


def taken_ips(db: Database, with_ipam: bool = True, family: int | None = 4) -> set[str]:
    """Belegte Adressen: auf Hosts, in Bauplänen und (mit ``with_ipam``) im IPAM vergebene. ``family`` 4 (Standard,
    für Serien), 6 oder None für beide; IPv6 in einheitlicher Schreibweise."""
    from .ipam import norm
    ips = {norm(r["address"]) for r in db.query("SELECT address FROM ip_addresses")}
    if with_ipam:
        from . import ipam
        ips |= ipam.used_ips(db)
    for r in _plans(db):
        net = r["plan"].get("network") or {}
        nics = [net] + list(r["plan"].get("extra_nics") or [])
        for cfg in [n.get(fam) or {} for n in nics for fam in ("ipv4", "ipv6")]:
            if cfg.get("mode") == "static" and cfg.get("address"):
                ips.add(norm(cfg["address"]))
    if family is None:
        return ips
    return {ip for ip in ips if (":" in ip) == (family == 6)}


def next_ips(db: Database, start: str, end: str, count: int) -> list[str]:
    """Die nächsten freien IPv4-Adressen im Bereich start…end (inklusive)."""
    try:
        a, b = ipaddress.IPv4Address(start.split("/")[0]), ipaddress.IPv4Address(end.split("/")[0])
    except ValueError:
        raise PlanError("Serie: IP-Bereich mit zwei IPv4-Adressen angeben (von … bis)") from None
    if b < a:
        raise PlanError(f"Serie: IP-Bereich {a}–{b} – das Ende liegt vor dem Anfang")
    if int(b) - int(a) > 4096:
        raise PlanError("Serie: IP-Bereich höchstens 4096 Adressen")
    taken = taken_ips(db)
    free = []
    ip = a
    while ip <= b and len(free) < count:
        if str(ip) not in taken:
            free.append(str(ip))
        ip += 1
    if len(free) < count:
        raise PlanError(f"Serie: IP-Bereich {a}–{b} reicht nicht – nur noch {pl_count(len(free), 'Adresse|Adressen')} frei, "
                        f"{count} gebraucht")
    return free


def preview(db: Database, series: dict, ip_start: str = "", count: int | None = None) -> list[dict]:
    """Was entstehen würde: [{"hostname", "ip"}] – ohne etwas anzulegen."""
    count = count or series["count"]
    numbers = next_numbers(db, series, count)
    ips = next_ips(db, ip_start, series["ip_end"], count) if ip_start and series.get("ip_end") else [""] * count
    return [{"hostname": hostname(series, n), "number": n, "ip": ip} for n, ip in zip(numbers, ips)]


def expand(db: Database, raw: dict, series: dict, count: int | None = None) -> list[dict]:
    """Rohdaten eines Bauplans je Maschine der Serie kopieren: Hostname und (bei fester IPv4 mit Bereich) Adresse."""
    v4 = ((raw.get("network") or {}).get("ipv4") or {})
    static = v4.get("mode") == "static"
    start = str(v4.get("address") or "").split("/")[0] if static else ""
    if static and not series.get("ip_end"):
        if (count or series["count"]) > 1:
            raise PlanError("Serie mit fester IPv4: IP-Bereich angeben (bis …) – sonst bekämen alle dieselbe Adresse")
    items = preview(db, series, start if static else "", count)
    out = []
    suffix = ""
    addr = str(v4.get("address") or "")
    if "/" in addr:
        suffix = "/" + addr.split("/", 1)[1]
    for it in items:
        r = json.loads(json.dumps(raw))
        r["hostname"] = it["hostname"]
        if static and it["ip"]:
            r["network"]["ipv4"]["address"] = it["ip"] + suffix
        r["series"] = {"prefix": series["prefix"], "name": series["name"], "digits": series["digits"],
                       "number": it["number"], "ip_start": start if static else "",
                       "ip_end": series.get("ip_end", "") if static else ""}
        out.append(r)
    return out


def edit_info(db: Database, raw: dict, old: dict, method: str, os_name: str) -> dict:
    """Serie beim Bearbeiten eines Bauplans: Präfix, Name, Stellen, Nummer (leer = bisherige bzw. nächste freie) und
    IP-Bereich für weitere Hosts. -> gespeicherte Serie (wie bei „expand“)."""
    ser = normalize(dict(raw, count=1), method, os_name)
    if not ser:
        raise PlanError("Serie: Name angeben (z. B. ws für lxws01)")
    before = (old.get("plan") or {}).get("series") or {}
    number = str(raw.get("number") or "").strip()
    if number:
        if not number.isdigit() or not 1 <= int(number) < 10 ** ser["digits"]:
            raise PlanError(f"Serie: Nummer 1 bis {10 ** ser['digits'] - 1}")
        number = int(number)
    elif before.get("prefix") == ser["prefix"] and before.get("name") == ser["name"] and before.get("number"):
        number = int(before["number"])
    else:
        number = next_numbers(db, ser, 1)[0]
    name = hostname(ser, number)
    own = (old.get("hostname") or "").lower()
    if name != own and name in taken_names(db):
        raise PlanError(f"Serie: {name} ist schon vergeben – andere Nummer wählen oder leer lassen")
    start = str(raw.get("ip_start") or "").strip().split("/")[0]
    if start or ser["ip_end"]:
        if not (start and ser["ip_end"]):
            raise PlanError("Serie: IP-Bereich mit Anfang und Ende angeben (oder beide leer)")
        try:
            a, b = ipaddress.IPv4Address(start), ipaddress.IPv4Address(ser["ip_end"])
        except ValueError:
            raise PlanError("Serie: IP-Bereich mit zwei IPv4-Adressen angeben (von … bis)") from None
        if b < a:
            raise PlanError(f"Serie: IP-Bereich {a}–{b} – das Ende liegt vor dem Anfang")
    return {"prefix": ser["prefix"], "name": ser["name"], "digits": ser["digits"], "number": number,
            "ip_start": start, "ip_end": ser["ip_end"]}


def from_plan(plan: dict) -> dict | None:
    """Serie eines vorhandenen Bauplans (für „Weitere Hosts dieser Serie“)."""
    s = plan.get("series")
    if not s or not s.get("name"):
        return None
    return {"prefix": s.get("prefix", ""), "name": s["name"], "digits": int(s.get("digits") or 2), "count": 1,
            "ip_end": s.get("ip_end", "")}


def clone_raw(plan: dict) -> dict:
    """Bauplan als Vorlage für die nächste Maschine der Serie: ohne VM, MAC, Bestelldaten."""
    r = json.loads(json.dumps(plan))
    for key in ("reference", "order_template", "series"):
        r.pop(key, None)
    r["mac"] = ""
    px = r.get("proxmox")
    if isinstance(px, dict):
        for key in ("vmid", "built_template"):
            px.pop(key, None)
    s = plan.get("series") or {}
    v4 = (r.get("network") or {}).get("ipv4") or {}
    if v4.get("mode") == "static" and s.get("ip_start"):
        addr = str(v4.get("address") or "")
        v4["address"] = s["ip_start"] + ("/" + addr.split("/", 1)[1] if "/" in addr else "")
    return r
