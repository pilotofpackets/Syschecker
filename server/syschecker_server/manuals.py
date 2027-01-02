"""Handbuch im Produkt: die Anleitungen aus ``docs/`` (und INSTALL.md) als Seiten unter ``/help/handbuch/<name>``.

Die Oberfläche verweist nie auf Dateien im Repository, sondern hierher – ohne Internet und ohne Zugriff auf GitHub.
Das Paket bringt die Dateien mit (``[tool.setuptools.data-files]`` → ``<venv>/share/syschecker``); beim Start aus dem
Repository werden sie dort gelesen. HTML in den Dateien wird nie ausgegeben (``html=False``), Links zwischen den
Anleitungen führen auf die passende Handbuch-Seite, Links auf nicht mitgelieferte Dateien werden zu Text.
"""

from __future__ import annotations

import re
import sys
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path

from markupsafe import Markup, escape

from .helpcontent import ROLE_RANK, T


@dataclass(frozen=True)
class Manual:
    group: str                 # Schlüssel aus GROUPS
    title: T
    text: T                    # ein Satz: worum es geht
    de: str                    # Datei, relativ zum Repository
    en: str = ""               # englische Fassung (leer: gibt es nicht)
    role: str = "viewer"


GROUPS = {
    "start": T("Einstieg", "Getting started"),
    "machines": T("Maschinen", "Machines"),
    "proxmox": T("Proxmox und neue Maschinen", "Proxmox and new machines"),
    "watch": T("Überwachen und melden", "Monitoring and alerts"),
    "operate": T("syschecker betreiben", "Running syschecker"),
    "api": T("API", "API"),
}

M = Manual
MANUALS: dict[str, Manual] = {
    "installation": M("start", T("Installation", "Installation"),
        T("syschecker installieren, einrichten und aktualisieren.", "Install, set up and update syschecker."),
        "INSTALL.md", "docs/en/INSTALL.md", "admin"),
    "funktionen": M("start", T("Funktionsübersicht", "Feature overview"),
        T("Alles, was syschecker kann, nach Bereichen.", "Everything syschecker can do, by area."),
        "docs/funktionen.md", "docs/en/features.md"),
    "clients": M("machines", T("Clients", "Clients"),
        T("Arbeitsplätze und Laptops mit Linux, Windows und macOS.", "Workstations and laptops with Linux, Windows and macOS."),
        "docs/clients.md"),
    "windows": M("machines", T("Windows", "Windows"),
        T("Windows-VMs, Agent, Domäne und Gruppenrichtlinien.", "Windows VMs, agent, domain and group policies."),
        "docs/windows.md"),
    "macos": M("machines", T("macOS", "macOS"),
        T("Macs aufnehmen, Berechtigungen und MDM.", "Add Macs, permissions and MDM."), "docs/macos.md"),
    "ios": M("machines", T("iPhone und iPad", "iPhone and iPad"),
        T("Geräte über die App melden.", "Report devices through the app."), "docs/ios.md"),
    "app": M("machines", T("App", "App"),
        T("Die App koppeln, Push-Mitteilungen einrichten.", "Pair the app, set up push notifications."), "docs/app.md"),
    "inventar": M("machines", T("Inventar", "Inventory"),
        T("Hardware, Seriennummern, Garantie, Import und Export.", "Hardware, serial numbers, warranty, import and export."),
        "docs/inventar.md"),
    "git": M("machines", T("Git-Projekte", "Git projects"),
        T("Repositories auf Servern klonen und aktualisieren.", "Clone and update repositories on servers."), "docs/git.md"),
    "dienstzugang": M("machines", T("Dienstzugang", "Service access"),
        T("Ein anderes System darf per SSH genau einen Befehl ausführen.", "Let another system run exactly one command over SSH."),
        "docs/dienstzugang.md", "docs/en/service-access.md"),
    "proxmox": M("proxmox", T("Proxmox", "Proxmox"),
        T("Umgebungen, VMs, Sicherung, Wiederherstellung und Zustand.", "Environments, VMs, backup, restore and health."),
        "docs/proxmox.md", "docs/en/proxmox.md"),
    "bauplan": M("proxmox", T("Neuer Host per Bauplan", "New host by blueprint"),
        T("Neue Maschinen fertig installieren lassen.", "Have new machines installed completely."), "docs/bauplan.md"),
    "zero-touch": M("proxmox", T("Zero-Touch: welcher Weg wofür?", "Zero touch: which way for what?"),
        T("Proxmox, PXE oder USB-Stick im Vergleich.", "Proxmox, PXE or USB stick compared."), "docs/zero-touch.md"),
    "pxe": M("proxmox", T("PXE-Installation", "PXE installation"),
        T("Maschinen über das Netzwerk installieren.", "Install machines over the network."), "docs/pxe.md"),
    "ipam": M("proxmox", T("IPAM", "IPAM"),
        T("NetBox oder eine eigene API anbinden.", "Connect NetBox or your own API."),
        "docs/ipam.md", "docs/en/ipam.md"),
    "zustand": M("watch", T("Zustand", "Health"),
        T("Speicherplatz, Dienste, Zertifikate, Last und Grenzwerte.", "Disk space, services, certificates, load and thresholds."),
        "docs/zustand.md"),
    "cis": M("watch", T("CIS-Abgleich", "CIS check"),
        T("Linux-Maschinen gegen die CIS-Regeln prüfen.", "Check Linux machines against the CIS rules."),
        "docs/cis.md", "docs/en/cis.md"),
    "bereitschaft": M("watch", T("Bereitschaft", "On call"),
        T("Alarme, Bestätigen und Eskalation.", "Alerts, acknowledging and escalation."),
        "docs/bereitschaft.md", "docs/en/oncall.md"),
    "log-weiterleitung": M("watch", T("Log-Weiterleitung", "Log forwarding"),
        T("Meldungen und Protokolle an Syslog, Splunk oder ein SIEM.", "Events and logs to syslog, Splunk or a SIEM."),
        "docs/log-weiterleitung.md"),
    "monitoring": M("watch", T("Prometheus und Grafana", "Prometheus and Grafana"),
        T("Metriken abrufen, Beispiel-Alarme und Dashboard.", "Fetch metrics, sample alerts and dashboard."), "docs/monitoring.md"),
    "anmeldung": M("operate", T("Anmeldung über LDAP und SSO", "Sign-in with LDAP and SSO"),
        T("Active Directory, LDAP und OpenID Connect.", "Active Directory, LDAP and OpenID Connect."),
        "docs/anmeldung.md", role="admin"),
    "tls": M("operate", T("HTTPS und Zertifikate", "HTTPS and certificates"),
        T("Eigene CA, Let’s Encrypt oder ein eigenes Zertifikat.", "Own CA, Let’s Encrypt or your own certificate."),
        "docs/tls.md", role="admin"),
    "netzwerk": M("operate", T("Netzwerkzugriffe", "Network access"),
        T("Welche Ports und Adressen Server und Agent brauchen.", "Which ports and addresses server and agent need."),
        "docs/netzwerk.md", role="admin"),
    "standby": M("operate", T("PostgreSQL und Standby-Server", "PostgreSQL and standby server"),
        T("Einen zweiten Server übernehmen lassen.", "Let a second server take over."),
        "docs/standby.md", "docs/en/standby.md", "admin"),
    "architektur": M("operate", T("Architektur", "Architecture"),
        T("Aufbau und getrennte Container.", "Structure and separate containers."),
        "docs/architektur.md", "docs/en/architecture.md", "admin"),
    "sicherheit": M("operate", T("Sicherheit", "Security"),
        T("Was der Agent darf, Schlüssel, Kommunikationswege.", "What the agent may do, keys, communication paths."),
        "docs/sicherheit.md", "docs/en/security.md", "admin"),
    "releases": M("operate", T("Releases und Signaturen", "Releases and signatures"),
        T("Releases signieren, prüfen und die Stückliste (SBOM).", "Sign and verify releases, and the bill of materials (SBOM)."),
        "docs/releases.md", role="admin"),
    "api": M("api", T("Alle Endpunkte", "All endpoints"),
        T("Jeder Endpunkt der REST-API mit nötiger Rolle.", "Every REST API endpoint with the required role."),
        "docs/api.md", "docs/en/api.md"),
    "api-vms": M("api", T("VMs per API bestellen", "Order VMs through the API"),
        T("Neue VMs aus eigenen Skripten anlegen.", "Create new VMs from your own scripts."), "docs/api-vms.md"),
}

# Anleitung zur Seite (Hilfe-Seitenleiste) – Schlüssel aus helpcontent.PAGES
FOR_PAGE = {
    "/clients": "clients", "/settings/clients": "clients", "/apps/outdated": "clients", "/inventory": "inventar",
    "/git": "git", "/health": "zustand", "/settings/health": "zustand", "/cis": "cis", "/oncall": "bereitschaft",
    "/seclog": "log-weiterleitung", "/settings/log-forwarding": "log-weiterleitung", "/vms": "proxmox",
    "/proxmox-health": "proxmox", "/backups": "proxmox", "/vm-policies": "proxmox", "/vm-templates": "proxmox",
    "/settings/proxmox": "proxmox", "/plans": "bauplan", "/provisioning": "zero-touch", "/settings/windows": "windows",
    "/settings/ipam": "ipam", "/network": "ipam", "/settings/auth": "anmeldung", "/settings/devices": "app",
    "/settings/server": "tls", "/settings/update": "releases", "/setup": "installation", "/baseline": "sicherheit",
}

_BY_FILE = {Path(f).as_posix(): slug for slug, m in MANUALS.items() for f in (m.de, m.en) if f}

_BY_NAME = {f.rsplit("/", 1)[-1]: f for f in _BY_FILE}


def _roots() -> list[Path]:
    return [Path(__file__).resolve().parents[2], Path(sys.prefix) / "share" / "syschecker"]


def _read(rel: str) -> str:
    for root in _roots():
        try:
            return (root / rel).read_text(encoding="utf-8")
        except OSError:
            continue
    return ""


def anchor(text: str) -> str:
    """Sprungmarke wie auf GitHub: klein, ohne Satzzeichen, Leerzeichen als „-“."""
    return re.sub(r"[^\w\- ]", "", text.strip().lower()).replace(" ", "-")


def _target(href: str, source: str) -> str | None:
    """Ziel eines Links: Handbuch-Seite, Sprungmarke oder Internet-Adresse; None = nicht mitgeliefert (nur Text)."""
    if href.startswith("#"):
        return href
    if re.match(r"https?://", href):
        return href
    path, _, frag = href.partition("#")
    parts: list[str] = []
    for p in (Path(source).parent / path).parts:
        if p == "..":
            if not parts:
                return None
            parts.pop()
        elif p != ".":
            parts.append(p)
    rel = "/".join(parts)
    if rel == "CHANGELOG.md":
        return "/about"
    slug = _BY_FILE.get(rel)
    return f"/help/handbuch/{slug}" + (f"#{frag}" if frag else "") if slug else None


def _resolve_links(tok, rel: str, lang: str) -> None:
    """Verweise eines Absatzes: auf die Anleitungen in syschecker, sonst nach außen oder nur als Text."""
    if tok.type != "inline":
        return
    open_links = []
    for c in tok.children or []:
        if open_links and c.type in ("text", "code_inline") and re.fullmatch(r"[\w./-]+\.md", c.content):
            slug = _BY_FILE.get(_BY_NAME.get(c.content.rsplit("/", 1)[-1], ""), "")   # Dateiname → Titel
            if slug:
                c.type, c.tag, c.content = "text", "", MANUALS[slug].title.get(lang)
        if c.type == "link_open":
            to = _target(str(c.attrGet("href") or ""), rel)
            open_links.append(to)
            if to is None:
                c.type, c.tag, c.attrs = "span_open", "span", {}
            else:
                c.attrSet("href", to)
                if to.startswith("http"):
                    c.attrSet("target", "_blank")
                    c.attrSet("rel", "noopener noreferrer")
        elif c.type == "link_close" and open_links and open_links.pop() is None:
            c.type, c.tag = "span_close", "span"
        elif c.type == "image":                               # Bilder sind nicht dabei: Beschriftung zeigen
            c.type, c.tag, c.attrs, c.children = "text", "", {}, None


@lru_cache(maxsize=64)
def release_notes(text: str) -> Markup:
    """Abschnitt eines Releases aus CHANGELOG.md zum Anzeigen. HTML darin bleibt Text: Er kommt aus dem Repository."""
    from markdown_it import MarkdownIt
    md = MarkdownIt("commonmark", {"html": False})
    tokens = md.parse(text)
    for tok in tokens:
        _resolve_links(tok, "CHANGELOG.md", "de")
    return Markup(md.renderer.render(tokens, md.options, {}))


@lru_cache(maxsize=2 * len(MANUALS))
def _render(rel: str) -> tuple[str, tuple]:
    """(HTML ohne Hauptüberschrift, Inhaltsverzeichnis ((Sprungmarke, Text), …)) einer Datei."""
    from markdown_it import MarkdownIt
    text = _read(rel)
    if not text:
        return "", ()
    # Verweis auf die andere Sprachfassung: im Handbuch wählt sie die Spracheinstellung
    text = re.sub(r"[ ]?\*?English: \[[^\]]*\]\([^)]*\)\.?\*?", "", text)
    lang = "en" if "/en/" in rel else "de"
    md = MarkdownIt("commonmark", {"html": False}).enable(["table", "strikethrough"])
    tokens = md.parse(text)
    out, toc, seen, skip = [], [], {}, False
    for i, tok in enumerate(tokens):
        if tok.type == "heading_open":
            inline = tokens[i + 1]
            plain = "".join(c.content for c in inline.children or [] if c.type in ("text", "code_inline"))
            skip = tok.tag == "h1" and not out                      # steht schon als Seitentitel da
            slug = anchor(plain)
            n = seen[slug] = seen.get(slug, -1) + 1
            slug = f"{slug}-{n}" if n else slug
            tok.attrSet("id", slug)
            if tok.tag == "h2":
                toc.append((slug, plain))
        _resolve_links(tok, rel, lang)
        if not skip:
            out.append(tok)
        elif tok.type == "heading_close":
            skip = False
    return md.renderer.render(out, md.options, {}), tuple(toc)


def allowed(slug: str, role: str) -> bool:
    m = MANUALS.get(slug)
    return bool(m) and ROLE_RANK.get(role or "viewer", 0) >= ROLE_RANK[m.role]


def index(lang: str, role: str) -> list[dict]:
    """Alle Anleitungen, die die Rolle öffnen darf, nach Themen."""
    out = []
    for key, title in GROUPS.items():
        items = [{"slug": s, "title": m.title.get(lang), "text": m.text.get(lang), "href": f"/help/handbuch/{s}"}
                 for s, m in MANUALS.items() if m.group == key and allowed(s, role)]
        if items:
            out.append({"key": key, "title": title.get(lang), "items": items})
    return out


def link_for_page(key: str, lang: str, role: str) -> dict | None:
    slug = FOR_PAGE.get(key or "")
    if not slug or not allowed(slug, role):
        return None
    m = MANUALS[slug]
    return {"title": m.title.get(lang), "text": m.text.get(lang), "href": f"/help/handbuch/{slug}"}


def page(slug: str, lang: str) -> dict | None:
    """Eine Anleitung fertig zum Anzeigen; ``only_german``: es gibt (noch) keine englische Fassung. Der Text ist Markup:
    Er steht schon in seiner Sprache da und läuft nicht durch die Übersetzung der Oberfläche (webi18n)."""
    m = MANUALS.get(slug)
    if not m:
        return None
    rel = m.en if lang == "en" and m.en else m.de
    html, toc = _render(rel)
    if not html:
        html = f"<p>{escape(T('Die Anleitung fehlt in dieser Installation.', 'The manual is missing in this installation.').get(lang))}</p>"
    return {"slug": slug, "title": m.title.get(lang), "text": m.text.get(lang), "html": Markup(html),
            "toc": [{"id": a, "text": Markup(escape(t))} for a, t in toc], "only_german": lang == "en" and not m.en,
            "lang": "en" if rel == m.en else "de"}
