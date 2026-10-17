"""Firewall-Auswertung: Welche lauschenden Ports sind von außen erreichbar?

Arbeitet auf dem gemeinsamen Regelformat des Agents (ufw und firewalld). Die Bewertung folgt der
ufw-Logik "erste passende Regel gewinnt"; für firewalld ist sie eine gute Näherung.
"""

from __future__ import annotations

import re

OPEN, LIMITED, BLOCKED, LOCAL, NO_FIREWALL, DOCKER = (
    "offen", "eingeschränkt", "blockiert", "nur lokal", "offen (keine Firewall)", "offen (Docker umgeht Firewall)")
WINDOWS = "Firewall-Regeln"

_PUBLISHED_RE = re.compile(r"^(?P<ip>[^:]*|\[?[0-9a-f:]*\]?):(?P<port>\d+)->(?P<cport>\d+)/(?P<proto>\w+)$")


def rule_key(r: dict) -> str:
    """Lesbare, stabile Darstellung einer Regel (für Änderungshistorie)."""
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


def evaluate_port(fw: dict | None, port: int, proto: str, address: str) -> tuple[str, str]:
    """Liefert (Status, Detail) für einen lauschenden Port."""
    proto = proto.rstrip("6")
    if address.startswith("127.") or address == "::1":
        return LOCAL, ""
    if not fw or fw.get("type") == "none" or not fw.get("active"):
        return NO_FIREWALL, "keine aktive Firewall"
    if fw.get("type") == "windows":
        # Windows-Firewall: Regeln (oft Hunderte, auch programmbezogen) wertet syschecker nicht aus
        return WINDOWS, "Windows-Firewall aktiv – ob der Port freigegeben ist, steht in den Regeln"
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
        status, detail = evaluate_port(fw, int(p["port"]), proto, p.get("address") or "")
        container = published.get((int(p["port"]), proto))
        if container and fw and fw.get("active") and status in (BLOCKED, LIMITED):
            status, detail = DOCKER, (f"Container {container} veröffentlicht den Port über Docker-NAT; "
                                      f"Firewall-Regel ({detail}) greift nicht")
        result.append({**p, "exposure": status, "exposure_detail": detail, "container": container or ""})
    return result


def issues(fw: dict | None, exposure: list[dict]) -> list[dict]:
    out = []
    external = [e for e in exposure if e["exposure"] != LOCAL]
    if external and (not fw or fw.get("type") == "none"):
        out.append({"kind": "firewall", "severity": "warning",
                    "message": f"Keine Firewall installiert, {len(external)} Port(s) von außen erreichbar"})
    elif external and not fw.get("active"):
        out.append({"kind": "firewall", "severity": "warning",
                    "message": f"Firewall ({fw.get('type')}) ist inaktiv, {len(external)} Port(s) erreichbar"})
    elif fw and fw.get("active") and fw.get("default_incoming") == "allow":
        out.append({"kind": "firewall", "severity": "warning",
                    "message": "Firewall erlaubt eingehend standardmäßig alles (default allow)"})
    for e in exposure:
        if e["exposure"] == DOCKER:
            out.append({"kind": "firewall", "severity": "warning",
                        "message": f"Port {e['port']}/{e.get('proto')}: {e['exposure_detail']}"})
    return out


def profile_issues(profile: dict, fw: dict | None, exposure: list[dict]) -> list[dict]:
    out = []
    if (profile.get("firewall_required") or "").strip() in ("1", "true", "yes", "on"):
        if not fw or fw.get("type") == "none":
            out.append({"kind": "firewall", "severity": "critical", "message": "Firewall fehlt (vom Profil gefordert)"})
        elif not fw.get("active"):
            out.append({"kind": "firewall", "severity": "critical",
                        "message": f"Firewall {fw.get('type')} ist inaktiv (vom Profil gefordert)"})
    allowed = set()
    for line in (profile.get("allowed_ports") or "").splitlines():
        line = line.split("#", 1)[0].strip()
        if line:
            port, _, proto = line.partition("/")
            allowed.add((port.strip(), proto.strip() or "tcp"))
    if allowed:
        for e in exposure:
            proto = (e.get("proto") or "tcp").rstrip("6")
            if e["exposure"] in (OPEN, NO_FIREWALL, DOCKER) and (str(e["port"]), proto) not in allowed:
                out.append({"kind": "firewall", "severity": "warning",
                            "message": f"Port {e['port']}/{proto} ({e.get('process') or '?'}) ist von außen "
                                       f"erreichbar, aber im Profil nicht freigegeben"})
    return out
