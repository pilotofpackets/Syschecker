"""Menüleiste: auf jeder Seite oben, nach Funktionen gruppiert, alle Einträge erreichbar."""

import re

from conftest import script_of


def test_menu_groups_and_links(web):
    page = web.get("/dashboard").text
    nav = page.split("<nav aria-label=", 1)[1].split("</nav>", 1)[0]
    groups = re.findall(r"<summary[^>]*>([^<]+)</summary>", nav)
    assert groups == ["Übersicht", "Maschinen", "Software", "Sicherheit", "Updates &amp; Jobs", "Proxmox", "Bereitstellen",
                      "Verwaltung"]
    assert re.findall(r'<div class="menu-sec">([^<]+)</div>', nav)[:7] == ["Betrieb", "Hilfe", "Alle Maschinen", "Ordnen",
                                                                          "Anwendungen", "Zustand", "Ohne Agent"]
    assert 'href="/oncall"' in nav
    links = sorted(set(re.findall(r'href="(/[^"]*)"', nav)))
    assert "/changes" in links and "/settings/proxmox" in links and "/vms" in links
    for href in links:
        r = web.get(href)
        assert r.status_code == 200, href
        assert "<nav aria-label=" in r.text, href                       # Menü auf jeder Seite


def test_viewer_sees_no_admin_menu(app):
    from fastapi.testclient import TestClient

    from syschecker_server.security import hash_password
    app.state.db.create_user("leser", hash_password("leser-passwort-1"), "viewer")
    c = TestClient(app)
    c.post("/login", data={"username": "leser", "password": "leser-passwort-1", "next": "/"})
    page = c.get("/dashboard").text
    nav = page.split("<nav aria-label=", 1)[1].split("</nav>", 1)[0]
    assert ">Verwaltung<" not in nav and "/plans" not in nav and "/settings/proxmox" not in nav
    assert 'href="/vms"' in nav and 'href="/jobs"' in nav


def test_folded_sections_open_by_anchor(web):
    """Einstellungen und Massenaktionen sind eingeklappt; Weiterleitungen springen per Anker hinein."""
    page = web.get("/jobs").text
    assert '<dialog class="drawer" id="dlg-bulk"' in page and 'data-open="dlg-bulk"' in page
    assert '<section class="ptab panel" id="settings">' in web.get("/apps/outdated").text
    r = web.post("/clients/settings", data={"networks": "", "orphan_days": "30", "job_days": "14", "reboot_warn": "5"},
                 follow_redirects=False)
    assert r.headers["location"].startswith("/settings/clients")          # eigene Seite unter Verwaltung
    assert 'href="/settings/clients"' in web.get("/dashboard").text.split("<nav aria-label=", 1)[1].split("</nav>", 1)[0]


def test_no_full_page_reloads(web):
    """Aktualisieren tauscht nur Geändertes aus: keine <meta http-equiv="refresh"> mehr, Takt per sc-refresh,
    und die Auto-Aktualisierung wartet, solange der Benutzer klickt, tippt oder scrollt."""
    from pathlib import Path
    tpl = Path(__file__).resolve().parents[1] / "server" / "syschecker_server" / "templates"
    assert not [p.name for p in tpl.glob("*.html") if 'http-equiv="refresh"' in p.read_text(encoding="utf-8")]
    page = web.get("/jobs").text
    page += script_of(web, page)
    assert "SC.idle = function" in page and "keepState(targets[i], fresh)" in page and "if (!auto) location.reload()" in page
