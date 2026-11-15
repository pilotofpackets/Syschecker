"""docs/angriffsflaeche.md erzeugen: jede HTTP-Route des Servers mit Container, Anmeldung und Rolle.

    python tools/gen_attack_surface.py            # schreibt docs/angriffsflaeche.md
    python tools/gen_attack_surface.py --check    # Exitcode 1, wenn die Datei veraltet ist (Test)

Für Sicherheitstests (docs/sicherheitstest.md): Die Liste kommt aus den echten Routen und ihren Abhängigkeiten
(``api_role``, ``web_role``, ``api_user``, ``require_agent``) – nicht von Hand gepflegt. Routen ohne diese
Abhängigkeiten prüfen ihren Zugang selbst (Token im Pfad oder Parameter, Updater-Token …) oder sind öffentlich; sie
stehen in einem eigenen Abschnitt, weil sie besonders genau zu testen sind.
"""

from __future__ import annotations

import os
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "server"))
TARGET = os.path.join(ROOT, "docs", "angriffsflaeche.md")

# Routen ohne Anmelde-Abhängigkeit: was sie stattdessen prüfen (Pfad-Präfix -> Beschreibung)
OWN_CHECK = [
    ("/api/v1/updater/", "Updater-Token (`upd_…`, nur SHA-256 gespeichert)"),
    ("/api/v1/agent/enroll", "Registrierungs-, Einmal- oder Bauplan-Token im Body"),
    ("/api/v1/windows/setup", "Bauplan-Token (SMBIOS-Seriennummer der VM)"),
    ("/provision/", "Bereitstellungs-/Bauplan-Token im Pfad"),
    ("/boot", "öffentlich (Boot-Dateien, nur Lesen; Installationsnetz)"),
    ("/install.sh", "Registrierungs-Token als Parameter (Skript ohne Geheimnisse)"),
    ("/api/v1/auth/login", "Benutzername + Passwort (+ 2FA), Sperren nach Fehlversuchen"),
    ("/api/v1/app/feed", "Feed-Token der App (nur Meldungen lesen)"),
    ("/api/v1/app/stream", "Feed-Token der App (nur Meldungen lesen)"),
    ("/api/v1/app/device", "Geräte- oder Feed-Token der App"),
    ("/login", "Anmeldeseite: Passwort, 2FA, LDAP, SSO; Sperren nach Fehlversuchen"),
    ("/auth/", "Anmeldung (SSO-Rückruf mit state/nonce, 2FA-Schritt)"),
    ("/mfa", "zweiter Faktor während der Anmeldung (halb angemeldete Sitzung)"),
    ("/api/v1/vms/", "API-Token, Prüfung im Code: Admin oder Besteller (operator)"),
    ("/provision/firstboot", "Bauplan-Token als Parameter"),
    ("/account/", "wirkt nur mit Sitzung (ohne: nur Cookie für die Anmeldeseite bzw. 401)"),
    ("/logout", "beendet die eigene Sitzung"),
    ("/agent/", "öffentlich: feste Dateiliste, Agent-Code und Signatur ohne Geheimnisse"),
    ("/macos/", "öffentlich: Installer/Agent/Signatur ohne Geheimnisse (Token nur im Aufruf des Admins)"),
    ("/windows/", "öffentlich: Installer/Agent/Signatur ohne Geheimnisse (Token nur im Aufruf des Admins)"),
    ("/ca.crt", "öffentlich: CA-Zertifikat (öffentlicher Teil)"),
    ("/healthz", "öffentlich: Lebenszeichen ohne Inhalt"),
    ("/api/v1/app/info", "öffentlich: Name und Version für die Kopplung der App"),
    ("/api/docs", "öffentlich (nur aus Admin-Netzen): API-Beschreibung"),
    ("/openapi.json", "öffentlich (nur aus Admin-Netzen): API-Beschreibung"),
    ("/docs/", "öffentlich (nur aus Admin-Netzen): Teil der API-Beschreibung"),
]


def _auth(route) -> tuple[str, str]:
    """(Art, Rolle) aus den Abhängigkeiten der Route."""
    from syschecker_server.deps import api_role, api_user, require_agent, web_role

    def deps(dependant):
        for dep in getattr(dependant, "dependencies", []) or []:
            yield dep
            yield from deps(dep)

    for dep in deps(getattr(route, "dependant", None)):
        fn = dep.call
        qual = getattr(fn, "__qualname__", "")
        cells = [c.cell_contents for c in (getattr(fn, "__closure__", None) or ())
                 if isinstance(c.cell_contents, str)]
        role = next((c for c in cells if c in ("viewer", "operator", "admin")), "")
        if qual.startswith(api_role.__qualname__):
            return "API-Token oder Sitzung", role
        if qual.startswith(web_role.__qualname__):
            return "Web-Sitzung", role
        if fn is api_user:
            return "API-Token oder Sitzung", "angemeldet"
        if fn is require_agent:
            return "Agent-Token", "Host"
    return "", ""


def build() -> str:
    from syschecker_server import roles
    from syschecker_server.config import Settings
    from syschecker_server.main import create_app
    d = tempfile.mkdtemp()
    app = create_app(Settings(db_path=os.path.join(d, "t.db"), admin_password="x" * 16, background_tasks=False,
                              require_https=False, secure_cookies=False, boot_dir=os.path.join(d, "b")))

    def walk(routes, prefix=""):
        for r in routes:
            inner = getattr(r, "original_router", None)
            if inner is not None:
                ctx = getattr(r, "include_context", None)
                yield from walk(inner.routes, prefix + (getattr(ctx, "prefix", "") or ""))
            else:
                yield prefix, r

    rows = []
    for prefix, r in walk(app.routes):
        path = prefix + getattr(r, "path", "")
        methods = sorted(m for m in (getattr(r, "methods", None) or {"GET"}) if m not in ("HEAD", "OPTIONS"))
        if not path or not methods:
            continue
        sample = path.replace("{", "").replace("}", "")
        where = "ingest + web" if roles.allowed("ingest", sample) else "web"
        kind, role = _auth(r)
        if not kind:
            kind = next((text for p, text in OWN_CHECK if path.startswith(p)),
                        "statische Dateien" if path.startswith("/static") else "ohne Anmeldung / eigene Prüfung")
        for m in methods:
            rows.append((path, m, where, kind, role))
    rows = sorted(set(rows))
    agent = [x for x in rows if x[3] == "Agent-Token"]
    own = [x for x in rows if x[3] not in ("Agent-Token", "API-Token oder Sitzung", "Web-Sitzung")]
    api = [x for x in rows if x[3] == "API-Token oder Sitzung"]
    web = [x for x in rows if x[3] == "Web-Sitzung"]
    write = sum(1 for x in rows if x[1] != "GET")

    def table(items, with_role=True):
        out = ["| Methode | Pfad | erreichbar über | " + ("Rolle |" if with_role else "Prüfung |"),
               "|---|---|---|---|"]
        for path, m, where, kind, role in items:
            out.append(f"| {m} | `{path}` | {where} | {role or '–' if with_role else kind} |")
        return out

    out = ["# Angriffsfläche – alle HTTP-Routen", "",
           "Automatisch erzeugt aus den Routen des Servers (`python tools/gen_attack_surface.py`) – nicht von Hand "
           "ändern. Gehört zu [sicherheitstest.md](sicherheitstest.md).", "",
           "*erreichbar über*: In Docker beantwortet der Container **ingest** nur die Agent- und Installer-Pfade "
           "(von überall, auch aus dem Maschinennetz), **web** alles – aber nur aus `SYSCHECKER_ADMIN_NETS` "
           "([architektur.md](architektur.md)). *Rolle*: viewer < operator < admin; zusätzlich gelten die Rechte "
           "pro Hostgruppe. Schreibende Web-Anfragen (POST) mit fremdem `Origin` lehnt der Server ab (CSRF).", "",
           f"**{len(rows)} Routen**, davon {write} schreibend · {len(agent)} für Agents · {len(own)} ohne "
           f"Benutzer-Anmeldung (eigene Prüfung oder öffentlich) · {len(api)} API · {len(web)} Weboberfläche.", "",
           "## Ohne Benutzer-Anmeldung (eigene Prüfung oder öffentlich) – besonders genau testen", ""]
    out += table(own, with_role=False) + ["", "## Agents (Agent-Token je Host)", ""]
    out += table(agent) + ["", "## REST-API (API-Token `sc_…`, App-Geräte-Token oder Sitzung)", ""]
    out += table(api) + ["", "## Weboberfläche (Sitzungs-Cookie)", ""]
    out += table(web) + [""]
    return "\n".join(out)


if __name__ == "__main__":
    text = build()
    if "--check" in sys.argv:
        current = open(TARGET, encoding="utf-8").read() if os.path.exists(TARGET) else ""
        sys.exit(0 if current == text else 1)
    with open(TARGET, "w", encoding="utf-8") as fh:
        fh.write(text)
    print(f"{TARGET} geschrieben")
