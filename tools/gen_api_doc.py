"""docs/api.md (Deutsch) und docs/en/api.md (Englisch) aus der OpenAPI-Beschreibung des Servers erzeugen.

    python tools/gen_api_doc.py            # schreibt docs/api.md und docs/en/api.md
    python tools/gen_api_doc.py --check    # Exitcode 1, wenn eine der beiden veraltet ist (Test/CI)

Die englische Fassung nimmt die übersetzte OpenAPI-Beschreibung (/openapi.json mit Accept-Language: en).
"""

from __future__ import annotations

import os
import re
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "server"))

GROUPS = [  # (Titel, Pfad-Präfixe) – erste passende Gruppe gewinnt
    ("Agents und Einrichtung", ("/api/v1/agent", "/api/v1/windows/setup")),
    ("App (iPhone/iPad) – Anmeldung, Geräte, Meldungen", ("/api/v1/auth/", "/api/v1/app/", "/api/v1/account/devices",
                                                         "/api/v1/account/pairing", "/api/v1/devices",
                                                         "/api/v1/settings/app-push")),
    ("Git-Projekte", ("/api/v1/git-projects", "/api/v1/hosts/{host_id}/git-projects")),
    ("Hosts", ("/api/v1/hosts", "/api/v1/diagnose-topics")),
    ("Jobs und Massen-Jobs", ("/api/v1/jobs",)),
    ("Änderungen", ("/api/v1/changes",)),
    ("Zeitpläne, Wartungsfenster, Update-Steuerung", ("/api/v1/schedules", "/api/v1/maintenance-windows",
                                                     "/api/v1/updates")),
    ("Rollouts", ("/api/v1/rollouts",)),
    ("Hostgruppen und Teams", ("/api/v1/groups", "/api/v1/teams")),
    ("Profile, Mindestversionen, Kataloge", ("/api/v1/profiles", "/api/v1/min-versions", "/api/v1/package-catalog",
                                             "/api/v1/windows/programs", "/api/v1/software")),
    ("Inventar (gesamter Bestand)", ("/api/v1/packages", "/api/v1/containers", "/api/v1/kernels", "/api/v1/accounts",
                                     "/api/v1/network", "/api/v1/services", "/api/v1/cron", "/api/v1/certs",
                                     "/api/v1/files", "/api/v1/drift", "/api/v1/search", "/api/v1/summary",
                                     "/api/v1/metrics")),
    ("Grundschutz, Sicherheitslücken, Zustand", ("/api/v1/baseline", "/api/v1/vulns")),
    ("Baupläne", ("/api/v1/plans",)),
    ("Proxmox", ("/api/v1/proxmox", "/api/v1/vm-templates", "/api/v1/vms")),
    ("VM-Sicherung", ("/api/v1/vm-backup-targets", "/api/v1/vm-policies")),
    ("Bereitstellung (PXE, Tokens, Freigabe)", ("/api/v1/provisioning", "/api/v1/pending")),
    ("Benutzer, Konto, Tokens", ("/api/v1/users", "/api/v1/account", "/api/v1/tokens", "/api/v1/login-blocks")),
    ("Einstellungen", ("/api/v1/settings", "/api/v1/notifications")),
    ("Backups des Servers", ("/api/v1/backups",)),
    ("Berichte, Exporte, Audit-Log", ("/api/v1/exports", "/api/v1/reports", "/api/v1/audit")),
]


def role_of(op: dict, path: str) -> str:
    text = (op.get("description") or "") + (op.get("summary") or "")
    if path.startswith("/api/v1/agent/"):
        return "Agent-Token" if not path.endswith("/enroll") else "Registrierungs-Token"
    if path.startswith("/api/v1/windows/setup"):
        return "Bauplan-Token"
    if path.startswith("/provision/"):
        return "Provisionierungs-/Bauplan-Token im Pfad"
    if path in ("/install.sh",):
        return "Registrierungs-Token (Parameter)"
    if path in ("/ca.crt", "/api/v1/app/info", "/api/v1/auth/login"):
        return "öffentlich"
    if path in ("/api/v1/app/feed", "/api/v1/app/stream") or (path == "/api/v1/app/device" and op.get(
            "operationId", "").startswith("device_get")):
        return "angemeldet (auch Feed-Token)"
    if path.startswith("/api/v1/vms/") and op.get("operationId", "").startswith(("delete_vm", "rebuild_vm")):
        return "admin oder Besteller (operator)"
    m = re.search(r"Rolle '?(viewer|operator|admin)'?", text)
    return m.group(1) if m else ""


GROUPS_EN = {
    "Agents und Einrichtung": "Agents and setup",
    "App (iPhone/iPad) – Anmeldung, Geräte, Meldungen": "App (iPhone/iPad) – sign-in, devices, events",
    "Git-Projekte": "Git projects", "Hosts": "Hosts", "Jobs und Massen-Jobs": "Jobs and bulk jobs",
    "Änderungen": "Changes", "Zeitpläne, Wartungsfenster, Update-Steuerung": "Schedules, maintenance windows, update control",
    "Rollouts": "Rollouts", "Hostgruppen und Teams": "Host groups and teams",
    "Profile, Mindestversionen, Kataloge": "Profiles, minimum versions, catalogs",
    "Inventar (gesamter Bestand)": "Inventory (whole fleet)",
    "Grundschutz, Sicherheitslücken, Zustand": "Baseline, vulnerabilities, health", "Baupläne": "Blueprints",
    "Proxmox": "Proxmox", "VM-Sicherung": "VM backup", "Bereitstellung (PXE, Tokens, Freigabe)":
    "Provisioning (PXE, tokens, approval)", "Benutzer, Konto, Tokens": "Users, account, tokens",
    "Einstellungen": "Settings", "Backups des Servers": "Server backups",
    "Berichte, Exporte, Audit-Log": "Reports, exports, audit log", "Weitere": "Other",
}
ROLES_EN = {"angemeldet": "signed in", "öffentlich": "public", "Agent-Token": "agent token",
            "Registrierungs-Token": "enrollment token", "Bauplan-Token": "blueprint token",
            "Provisionierungs-/Bauplan-Token im Pfad": "provisioning/blueprint token in the path",
            "Registrierungs-Token (Parameter)": "enrollment token (parameter)",
            "angemeldet (auch Feed-Token)": "signed in (feed token too)",
            "admin oder Besteller (operator)": "admin or requester (operator)"}
HEAD_EN = [
    "# REST API – all endpoints", "",
    "Generated from the OpenAPI description (`python tools/gen_api_doc.py`) – do not edit by hand. "
    "German version: [../api.md](../api.md).",
    "Interactive, with all fields and examples: `https://<syschecker>/api/docs` (in the language of the request).", "",
    "Authentication: `Authorization: Bearer <API token>` (personal token under *My account → API tokens* or the "
    "global token). Roles: **viewer** reads, **operator** triggers, **admin** configures; permissions per host group "
    "apply here as well. The API never returns secrets (passwords, tokens, keys), only `…_set: true/false`; empty "
    "secret fields keep the old value when saving. Write calls are recorded in the audit log. Errors: `400` invalid, "
    "`403` role/host group, `404` unknown, `409` conflict/busy, `502` remote side (Proxmox, mail …) unreachable.", "",
    "Language: texts in responses (error messages, labels, events) come in English with the account language set to "
    "English, `Accept-Language: en` or `?lang=en`. Identifiers (names, status, kind …) stay unchanged; German "
    "identifiers get the translation next to them in `<field>_label` (`status_label`, `state_label`, `kind_label` …).",
    "",
]


def build(lang: str = "de") -> str:
    from fastapi.testclient import TestClient

    from syschecker_server.config import Settings
    from syschecker_server.deps import api_role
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

    def deps(dependant):
        for dep in getattr(dependant, "dependencies", []) or []:
            yield dep
            yield from deps(dep)

    roles = {}
    for prefix, r in walk(app.routes):  # Rolle aus der Abhängigkeit api_role(...) der Route
        for dep in deps(getattr(r, "dependant", None)):
            fn = dep.call
            cell = getattr(fn, "__closure__", None) or ()
            for c in cell:
                if isinstance(c.cell_contents, str) and c.cell_contents in ("viewer", "operator", "admin") \
                        and getattr(fn, "__qualname__", "").startswith(api_role.__qualname__):
                    for m in r.methods:
                        roles[(m, prefix + r.path)] = c.cell_contents
    spec = TestClient(app).get("/openapi.json", headers={"Accept-Language": lang}).json()
    ops = []
    for path, methods in spec["paths"].items():
        for method, op in methods.items():
            doc = (op.get("description") or "").strip().split("\n\n")[0].replace("\n", " ")
            role = roles.get((method.upper(), path)) or role_of(op, path) or "angemeldet"
            ops.append((path, method.upper(), ROLES_EN.get(role, role) if lang == "en" else role,
                        doc or op.get("summary", "")))
    out = ["# REST-API – alle Endpunkte", "",
           "Automatisch erzeugt aus der OpenAPI-Beschreibung (`python tools/gen_api_doc.py`) – nicht von Hand ändern. "
           "English: [en/api.md](en/api.md).",
           "Interaktiv mit allen Feldern und Beispielen: `https://<syschecker>/api/docs`.", "",
           "Anmeldung: `Authorization: Bearer <API-Token>` (persönliches Token unter *Mein Konto → API-Tokens* oder "
           "das globale Token). Rollen: **viewer** liest, **operator** löst aus, **admin** richtet ein; Rechte pro "
           "Hostgruppe gelten auch hier. Geheimnisse (Passwörter, Tokens, Schlüssel) liefert die API nie zurück, "
           "nur `…_set: true/false`; leere Geheimnis-Felder beim Speichern behalten den alten Wert. Schreibende "
           "Aufrufe stehen im Audit-Log. Fehler: `400` ungültig, `403` Rolle/Hostgruppe, `404` unbekannt, "
           "`409` Konflikt/belegt, `502` Gegenstelle (Proxmox, Mail …) nicht erreichbar.", "",
           "Sprache: Texte in den Antworten (Fehlermeldungen, Bezeichnungen, Meldungen) kommen in der Sprache des "
           "Kontos bzw. mit `Accept-Language: en` (oder `?lang=en`) englisch, sonst deutsch. Kennungen (Namen, "
           "Status, Art …) bleiben unverändert; deutsche Kennungen bekommen daneben die Übersetzung in "
           "`<feld>_label` (`status_label`, `state_label`, `kind_label`, `source_label`, `name_label` bei "
           "eingebauten Einträgen …). Bezeichnungs-Listen ({Kennung: Text}) kommen übersetzt. `/api/docs` zeigt diese Beschreibung ebenfalls in der Sprache der Anfrage. Details: "
           "[app.md](app.md#sprache).", "",
           f"**{len(ops)} Endpunkte.**", ""]
    if lang == "en":
        out = HEAD_EN + [f"**{len(ops)} endpoints.**", ""]
    used = set()
    for title, prefixes in GROUPS + [("Weitere", ("/",))]:
        rows = [o for o in ops if o[:2] not in used and o[0].startswith(prefixes)]
        if not rows:
            continue
        if lang == "en":
            out += [f"## {GROUPS_EN.get(title, title)}", "", "| Method | Path | Role | Purpose |", "|---|---|---|---|"]
        else:
            out += [f"## {title}", "", "| Methode | Pfad | Rolle | Zweck |", "|---|---|---|---|"]
        for path, method, role, doc in sorted(rows, key=lambda o: (o[0], o[1])):
            used.add((path, method))
            out.append(f"| {method} | `{path}` | {role} | {doc.replace('|', '/')[:220]} |")
        out.append("")
    return "\n".join(out)


if __name__ == "__main__":
    targets = {"de": os.path.join(ROOT, "docs", "api.md"), "en": os.path.join(ROOT, "docs", "en", "api.md")}
    stale = []
    for lang, target in targets.items():
        text = build(lang)
        if "--check" in sys.argv:
            current = open(target, encoding="utf-8").read() if os.path.exists(target) else ""
            if current != text:
                stale.append(target)
            continue
        os.makedirs(os.path.dirname(target), exist_ok=True)
        with open(target, "w", encoding="utf-8") as fh:
            fh.write(text)
        print(f"{target} geschrieben")
    if stale:
        print("veraltet: " + ", ".join(stale), file=sys.stderr)
        sys.exit(1)
