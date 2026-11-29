"""Netzwerk auf einen Blick: die aktive Netzwerkkarte (über die die Standardroute geht) mit Adressen, Gateway, DNS und
Suchdomänen – je Wert, ob er per DHCP kam oder statisch eingetragen ist (soweit der Agent es meldet)."""

from __future__ import annotations

SOURCES = {"dhcp": "automatisch (DHCP)", "static": "statisch", "mixed": "teils DHCP, teils statisch"}
SKIP = ("lo", "lo0", "veth", "docker", "br-", "cni", "flannel", "virbr", "utun", "awdl", "llw", "gif", "stf", "anpi",
        "bridge", "ap1", "Loopback")


KINDS = {"wifi": "WLAN", "ethernet": "LAN (Kabel)", "vpn": "VPN", "bridge": "Bridge", "tether": "iPhone/Bluetooth"}


def link_kind(nic: dict) -> str:
    """WLAN oder LAN: vom Agent gemeldet (macOS: Dienstname) oder aus Name/Beschreibung abgeleitet (Linux: wl*,
    Windows: „Wi-Fi“/„Wireless“ in der Adapterbeschreibung)."""
    if nic.get("kind") in KINDS:
        return nic["kind"]
    name, desc = str(nic.get("name") or ""), str(nic.get("description") or "")
    if name.startswith(("wl", "wlan", "ath", "wifi")) or any(w in desc.lower() for w in ("wi-fi", "wifi", "wireless",
                                                                                        "wlan", "802.11")):
        return "wifi"
    if name.startswith(("wg", "tun", "tap", "ppp", "utun", "ipsec")) or "vpn" in desc.lower() or "wireguard" in desc.lower():
        return "vpn"
    if name.startswith(("eth", "en", "eno", "ens", "enp", "em")) or any(w in desc.lower() for w in (
            "ethernet", "gbe", "gigabit", "lan", "realtek", "intel(r) ethernet", "virtio", "vmxnet")):
        return "ethernet"
    return ""


def _skip(name: str) -> bool:
    return not name or name.startswith(SKIP)


def summary(facts: dict | None) -> dict | None:
    """-> {iface, description, mac, state, speed, v4: [{address, prefix, dhcp}], v6: [...], gateway4, gateway6,
    dns, dns_source, search, search_source, others: [Name]} oder None ohne Netzwerkdaten."""
    net = (facts or {}).get("net") or {}
    ifaces = [i for i in net.get("interfaces") or [] if isinstance(i, dict)]
    if not ifaces:
        return None
    routes = [r for r in net.get("routes") or [] if isinstance(r, dict) and r.get("dst") == "default"]
    by_metric = sorted(routes, key=lambda r: (r.get("family") != "inet", r.get("metric") or 0))
    names = {i.get("name") for i in ifaces}
    primary = next((r.get("dev") for r in by_metric if r.get("dev") in names), None)

    def has_global(i):
        return any(a.get("address") and a.get("scope", "global") == "global" for a in i.get("addresses") or [])
    if not primary:
        primary = next((i.get("name") for i in ifaces if not _skip(i.get("name") or "") and has_global(i)), None)
    if not primary:
        return None
    nic = next(i for i in ifaces if i.get("name") == primary)
    addrs = nic.get("addresses") or []

    def fmt(a):
        return {"address": a.get("address"), "prefix": a.get("prefix"), "dhcp": bool(a.get("dynamic"))}
    v4 = [fmt(a) for a in addrs if a.get("family") == "inet" and a.get("address")]
    v6 = [fmt(a) for a in addrs if a.get("family") == "inet6" and a.get("address") and a.get("scope") == "global"]
    gw4 = next((r.get("gateway") for r in by_metric if r.get("dev") == primary and r.get("family") == "inet"
                and r.get("gateway")), "")
    gw6 = next((r.get("gateway") for r in by_metric if r.get("dev") == primary and r.get("family") == "inet6"
                and r.get("gateway")), "")
    dns = net.get("dns") if isinstance(net.get("dns"), dict) else {}
    others = [i.get("name") for i in ifaces if i.get("name") != primary and not _skip(i.get("name") or "")
              and has_global(i) and (i.get("state") or "up") in ("up", "unknown", "")]
    kind = link_kind(nic)
    return {"iface": primary, "description": nic.get("description") or "", "mac": nic.get("mac") or "",
            "kind": kind, "kind_label": KINDS.get(kind, ""), "ssid": str(nic.get("ssid") or "")[:64],
            "state": nic.get("state") or "", "speed": nic.get("speed") or "", "v4": v4, "v6": v6,
            "gateway4": gw4, "gateway6": gw6,
            "dns": [s for s in dns.get("servers") or [] if isinstance(s, str)][:8],
            "dns_source": dns.get("servers_source") if dns.get("servers_source") in SOURCES else "",
            "dns_dhcp": [s for s in dns.get("servers_dhcp") or [] if isinstance(s, str)][:10],
            "search": [s for s in dns.get("search") or [] if isinstance(s, str)][:8],
            "search_source": dns.get("search_source") if dns.get("search_source") in SOURCES else "",
            "others": others[:6]}
