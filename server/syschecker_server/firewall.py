"""Firewall-Auswertung: Welche lauschenden Ports sind von außen erreichbar?

Linux: gemeinsames Regelformat des Agents (ufw und firewalld). Die Bewertung folgt der ufw-Logik
"erste passende Regel gewinnt"; für firewalld ist sie eine gute Näherung.

Windows (Agent ab 0.12.0-win): eingeschaltete Eingangsregeln aus dem ActiveStore (lokal + GPO) mit Profil, Protokoll,
lokalen Ports, Gegenstellen, Programm und Dienst. Ausgewertet für die Profile der verbundenen Netze (Domäne, Privat,
Öffentlich): Blockieren-Regel vor Zulassen-Regel, sonst die Standardaktion des Profils. Nicht berücksichtigt:
„Blockierregeln außer Kraft setzen“ (IPsec), Schnittstellentypen und Edge Traversal.

macOS: die Programm-Firewall (socketfilterfw) arbeitet je Programm, nicht je Port – ausgewertet werden „alle
blockieren“, die Programmregeln und „signierte Software automatisch zulassen“. pf-Regeln bleiben außen vor.
"""

from __future__ import annotations

import re
from .plural import count as pl_count

OPEN, LIMITED, BLOCKED, LOCAL, NO_FIREWALL, DOCKER = (
    "offen", "eingeschränkt", "blockiert", "nur lokal", "offen (keine Firewall)", "offen (Docker umgeht Firewall)")
WINDOWS = "Firewall-Regeln"                     # Windows-Agent vor 0.12.0-win: Regeln nicht gemeldet
WIN_PROFILES = {"Domain": "Domäne", "Private": "Privat", "Public": "Öffentlich"}
_RPC_DYNAMIC = (49152, 65535)

_PUBLISHED_RE = re.compile(r"^(?P<ip>[^:]*|\[?[0-9a-f:]*\]?):(?P<port>\d+)->(?P<cport>\d+)/(?P<proto>\w+)$")


def win_rule_text(r: dict) -> str:
    """Windows-Regel kurz: Name (TCP 3389, Programm/Dienst)."""
    what = " ".join(x for x in ((r.get("proto") or "").upper().replace("ANY", "alle"),
                                (r.get("local_ports") or "").replace("Any", "")) if x) or "alle"
    extra = r.get("service") if r.get("service") not in (None, "", "Any") else \
        _basename(r.get("program")) if r.get("program") not in (None, "", "Any") else ""
    return f"{r.get('name') or '?'} ({what}{', ' + extra if extra else ''})"


def rule_key(r: dict) -> str:
    """Lesbare, stabile Darstellung einer Regel (für Änderungshistorie)."""
    if r.get("scope") == "app":                                                     # macOS
        return f"{(r.get('action') or '').upper()} IN {r.get('program') or '?'}"
    if r.get("local_ports") is not None or r.get("profiles") is not None:          # Windows
        return " ".join([(r.get("action") or "").upper(), "IN", win_rule_text(r), "from", r.get("remote") or "Any",
                         f"[{r.get('profiles') or 'Any'}]"])
    parts = [r.get("action", "").upper(), (r.get("direction") or "in").upper(), r.get("raw") or "?"]
    if r.get("iface"):
        parts.append(f"on {r['iface']}")
    parts.append(f"from {r.get('source') or 'Anywhere'}")
    if r.get("v6"):
        parts.append("(v6)")
    return " ".join(parts)


def _matches(rule: dict, port: int, proto: str, v6: bool) -> bool:
    if (rule.get("direction") or "in") != "in":
        return False
    if bool(rule.get("v6")) != v6:
        return False
    if rule.get("proto") and rule["proto"] != proto:
        return False
    ports = rule.get("ports")
    if ports is None:
        # Regel ohne Ports gilt für alle Ports – außer App-Profile, deren Ports wir nicht kennen
        return not rule.get("app")
    return any(a <= port <= b for a, b in ports)


def evaluate_port(fw: dict | None, port: int, proto: str, address: str,
                  listen: dict | None = None) -> tuple[str, str]:
    """Liefert (Status, Detail) für einen lauschenden Port. listen: der Eintrag des Agents (Windows: Prozesspfad und
    Dienste für programm- und dienstbezogene Regeln)."""
    proto = proto.rstrip("6")
    if address.startswith("127.") or address == "::1":
        return LOCAL, ""
    if fw and fw.get("type") == "windows" and isinstance(fw.get("rules"), list) and any(
            (fw.get("profiles") or {}).values()):
        return evaluate_windows(fw, port, proto, listen or {})        # je Profil, auch wenn eines aus ist
    if not fw or fw.get("type") == "none" or not fw.get("active"):
        return NO_FIREWALL, "keine aktive Firewall"
    if fw.get("type") == "macos":
        return evaluate_macos(fw, listen or {})
    if fw.get("type") == "windows":
        if not isinstance(fw.get("rules"), list):
            return WINDOWS, "Windows-Firewall aktiv – Regeln wertet erst der Windows-Agent ab 0.12.0-win aus"
        return evaluate_windows(fw, port, proto, listen or {})
    v6 = ":" in address and address != "::"
    rules = fw.get("rules") or []
    # "::" lauscht auf IPv4 und IPv6 – IPv4-Regeln sind dann maßgeblich
    candidates = [r for r in rules if _matches(r, port, proto, v6)]
    if v6 and not any(r.get("v6") for r in rules):
        # keine IPv6-Regeln (z. B. firewalld oder IPV6=no): IPv4-Regeln sind maßgeblich
        candidates = [r for r in rules if _matches(r, port, proto, False)]
    allowed_from: list[str] = []
    for r in candidates:
        src = r.get("source") or "Anywhere"
        anywhere = src.startswith("Anywhere") or src in ("0.0.0.0/0", "::/0")
        if r.get("action") in ("allow", "limit"):
            label = rule_key(r)
            if anywhere and not r.get("iface"):
                return OPEN, f"erlaubt durch: {label}"
            allowed_from.append(src + (f" auf {r['iface']}" if r.get("iface") else ""))
        elif r.get("action") in ("deny", "reject") and anywhere:
            break
    if allowed_from:
        return LIMITED, "nur von " + ", ".join(dict.fromkeys(allowed_from))
    if (fw.get("default_incoming") or "deny") == "allow":
        return OPEN, "Standard-Richtlinie eingehend: allow"
    return BLOCKED, f"Standard-Richtlinie eingehend: {fw.get('default_incoming') or 'deny'}"


# --------------------------------------------------------------------------
# Windows-Firewall


def _basename(path) -> str:
    return str(path or "").replace("/", "\\").rsplit("\\", 1)[-1].lower()


def _win_proto(rule_proto: str, proto: str) -> bool:
    p = str(rule_proto or "any").strip().lower()
    return p in ("any", "") or p == proto or (p == "6" and proto == "tcp") or (p == "17" and proto == "udp")


def _win_ports(spec: str, port: int) -> bool | None:
    """True/False; None = nur Schlüsselwörter (z. B. IPHTTPSIn), deren Ports wir nicht kennen."""
    items = [x.strip() for x in str(spec or "Any").split(",") if x.strip()]
    if not items or any(x.lower() == "any" for x in items):
        return True
    known = False
    for x in items:
        lo, _, hi = x.partition("-")
        if lo.isdigit() and (not hi or hi.isdigit()):
            known = True
            if int(lo) <= port <= int(hi or lo):
                return True
        elif x.lower() == "rpcepmap":
            known = True
            if port == 135:
                return True
        elif x.lower() in ("rpc", "rpc-epmap"):
            known = True
            if _RPC_DYNAMIC[0] <= port <= _RPC_DYNAMIC[1]:
                return True
    return False if known else None


def _win_program(rule: dict, listen: dict) -> bool:
    prog = str(rule.get("program") or "Any")
    if prog.lower() == "any":
        return True
    path = str(listen.get("path") or "").lower()
    if path:
        return path.replace("/", "\\") == prog.lower().replace("/", "\\")
    proc = str(listen.get("process") or "").lower()               # Pfad unbekannt: Dateiname vergleichen
    return bool(proc) and _basename(prog) in (proc, proc + ".exe")


def _win_service(rule: dict, listen: dict) -> bool:
    svc = str(rule.get("service") or "Any")
    if svc.lower() == "any":
        return True
    services = [str(x).lower() for x in listen.get("services") or []]
    if services:
        return svc.lower() in services
    return str(listen.get("process") or "").lower() in ("svchost", "svchost.exe", "lsass", "services")


def _win_profiles(rule: dict) -> set[str]:
    raw = str(rule.get("profiles") or "Any")
    if raw.strip().lower() in ("any", "", "all"):
        return set(WIN_PROFILES)
    return {p.strip() for p in raw.split(",") if p.strip()}


def _anywhere(remote: str) -> bool:
    return str(remote or "Any").strip().lower() in ("any", "*", "", "0.0.0.0/0", "::/0")


def _win_matches(rule: dict, port: int, proto: str, listen: dict) -> bool:
    if (rule.get("direction") or "in") != "in" or not _win_proto(rule.get("proto"), proto):
        return False
    ports = _win_ports(rule.get("local_ports"), port)
    if ports is False:
        return False
    if ports is None and str(rule.get("program") or "Any").lower() == "any" and \
            str(rule.get("service") or "Any").lower() == "any":
        return False                                   # nur Schlüsselwort-Ports, kein Programm: unklar → nicht
    return _win_program(rule, listen) and _win_service(rule, listen)


def _win_profile(fw: dict, profile: str, rules: list[dict], port: int, proto: str,
                 listen: dict) -> tuple[str, str]:
    if not (fw.get("profiles") or {}).get(profile, True):
        return OPEN, "Firewall im Profil aus"
    hits = [r for r in rules if profile in _win_profiles(r) and _win_matches(r, port, proto, listen)]
    block = next((r for r in hits if r.get("action") == "block" and _anywhere(r.get("remote"))), None)
    if block:
        return BLOCKED, f"blockiert durch: {win_rule_text(block)}"
    if (fw.get("profile_allow_rules") or {}).get(profile) is False:
        return BLOCKED, "eingehende Zulassen-Regeln im Profil abgeschaltet"
    allows = [r for r in hits if r.get("action") == "allow"]
    free = next((r for r in allows if _anywhere(r.get("remote"))), None)
    if free:
        return OPEN, f"erlaubt durch: {win_rule_text(free)}"
    if allows:
        remotes = dict.fromkeys(x.strip() for r in allows for x in str(r.get("remote") or "").split(",") if x.strip())
        return LIMITED, "nur von " + ", ".join(list(remotes)[:6]) + (" …" if len(remotes) > 6 else "") + \
            f" ({win_rule_text(allows[0])})"
    default = (fw.get("profile_default_in") or {}).get(profile) or (
        "allow" if fw.get("default_incoming") == "allow" else "block")
    if default == "allow":
        return OPEN, "Standard eingehend: zulassen"
    return BLOCKED, "Standard eingehend: blockieren, keine passende Regel"


def evaluate_windows(fw: dict, port: int, proto: str, listen: dict) -> tuple[str, str]:
    """Windows-Firewall: für jedes Profil der verbundenen Netze auswerten; das offenste Ergebnis zählt."""
    rules = [r for r in fw.get("rules") or [] if isinstance(r, dict)]
    known = list((fw.get("profiles") or {}) or WIN_PROFILES)
    active = [p for p in fw.get("active_profiles") or [] if p in WIN_PROFILES] or known
    rank = {OPEN: 0, LIMITED: 1, BLOCKED: 2}
    results = [(p, *_win_profile(fw, p, rules, port, proto, listen)) for p in active]
    results.sort(key=lambda x: rank[x[1]])
    profile, status, detail = results[0]
    if len(active) > 1 or fw.get("active_profiles"):
        detail = f"Profil {WIN_PROFILES.get(profile, profile)}: {detail}"
    return status, detail


# --------------------------------------------------------------------------
# macOS-Firewall (programmbezogen)

_APPLE_PREFIXES = ("/System/", "/usr/", "/bin/", "/sbin/", "/Library/Apple/")


def evaluate_macos(fw: dict, listen: dict) -> tuple[str, str]:
    if fw.get("block_all"):
        return BLOCKED, "alle eingehenden Verbindungen blockiert (außer DHCP, Bonjour, IPsec)"
    path = str(listen.get("path") or "")
    for r in fw.get("rules") or []:
        prog = str(r.get("program") or "")
        if prog and path and (path == prog or path.startswith(prog.rstrip("/") + "/")):
            return (OPEN, f"Programm zugelassen: {prog}") if r.get("action") == "allow" else \
                (BLOCKED, f"Programm blockiert: {prog}")
    if path.startswith(_APPLE_PREFIXES) and fw.get("allow_signed", True):
        return OPEN, "integriertes Apple-Programm (automatisch zugelassen)"
    if fw.get("allow_signed_downloaded"):
        return OPEN, "keine Regel – signierte Programme werden automatisch zugelassen"
    return BLOCKED, "keine Regel – macOS fragt beim Start des Programms bzw. blockiert"


def docker_published_ports(containers: list[dict]) -> dict[tuple[int, str], str]:
    """{(Host-Port, Protokoll): Containername} für veröffentlichte Ports (nicht nur 127.0.0.1)."""
    published = {}
    for c in containers:
        for spec in c.get("ports") or []:
            m = _PUBLISHED_RE.match(spec)
            if m and not m.group("ip").startswith("127.") and m.group("ip") not in ("::1", "[::1]"):
                published[(int(m.group("port")), m.group("proto"))] = c.get("name") or "?"
    return published


def analyze(fw: dict | None, listening: list[dict], containers: list[dict]) -> list[dict]:
    published = docker_published_ports(containers)
    result = []
    for p in listening:
        proto = (p.get("proto") or "tcp").rstrip("6")
        status, detail = evaluate_port(fw, int(p["port"]), proto, p.get("address") or "", p)
        container = published.get((int(p["port"]), proto))
        if container and fw and fw.get("active") and status in (BLOCKED, LIMITED):
            status, detail = DOCKER, (f"Container {container} veröffentlicht den Port über Docker-NAT; "
                                      f"Firewall-Regel ({detail}) greift nicht")
        result.append({**p, "exposure": status, "exposure_detail": detail, "container": container or ""})
    return result


def issues(fw: dict | None, exposure: list[dict], accepted: bool = False) -> list[dict]:
    """``accepted``: Grundschutz-Ausnahme „Firewall aktiv“ für den Host – dann keine Warnung für fehlende,
    inaktive oder offene (default allow) Firewall; Docker-Ports an einer aktiven Firewall vorbei bleiben."""
    out = []
    external = [e for e in exposure if e["exposure"] != LOCAL]
    if accepted:
        pass
    elif external and (not fw or fw.get("type") == "none"):
        out.append({"kind": "firewall", "severity": "warning",
                    "message": f"Keine Firewall installiert, {pl_count(len(external), 'Port|Ports')} von außen erreichbar"})
    elif external and not fw.get("active"):
        out.append({"kind": "firewall", "severity": "warning",
                    "message": f"Firewall ({fw.get('type')}) ist inaktiv, {pl_count(len(external), 'Port|Ports')} erreichbar"})
    elif fw and fw.get("active") and fw.get("default_incoming") == "allow":
        out.append({"kind": "firewall", "severity": "warning",
                    "message": "Firewall erlaubt eingehend standardmäßig alles (default allow)"})
    for e in exposure:
        if e["exposure"] == DOCKER:
            out.append({"kind": "firewall", "severity": "warning",
                        "message": f"Port {e['port']}/{e.get('proto')}: {e['exposure_detail']}"})
    return out


def profile_ports(profile: dict) -> set:
    """Im Profil freigegebene Ports als {(port, proto)} – Zeilen wie „443/tcp“ oder „53/udp # DNS“."""
    allowed = set()
    for line in (profile.get("allowed_ports") or "").splitlines():
        line = line.split("#", 1)[0].strip()
        if line:
            port, _, proto = line.partition("/")
            allowed.add((port.strip(), proto.strip().lower() or "tcp"))
    return allowed


def profile_issues(profile: dict, fw: dict | None, exposure: list[dict]) -> list[dict]:
    out = []
    if (profile.get("firewall_required") or "").strip() in ("1", "true", "yes", "on"):
        if not fw or fw.get("type") == "none":
            out.append({"kind": "firewall", "severity": "critical", "message": "Firewall fehlt (vom Profil gefordert)"})
        elif not fw.get("active"):
            out.append({"kind": "firewall", "severity": "critical",
                        "message": f"Firewall {fw.get('type')} ist inaktiv (vom Profil gefordert)"})
    allowed = profile_ports(profile)
    if allowed:
        seen = set()
        for e in exposure:
            proto = (e.get("proto") or "tcp").rstrip("6")
            if e["exposure"] in (OPEN, NO_FIREWALL, DOCKER) and (str(e["port"]), proto) not in allowed \
                    and (e["port"], proto) not in seen:          # IPv4 und IPv6 = eine Meldung
                seen.add((e["port"], proto))
                out.append({"kind": "firewall", "severity": "warning",
                            "message": f"Port {e['port']}/{proto} ({e.get('process') or '?'}) ist von außen "
                                       f"erreichbar, aber im Profil nicht freigegeben"})
    return out
