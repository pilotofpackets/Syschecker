"""Menüleiste: auf jeder Seite oben, nach Funktionen gruppiert, alle Einträge erreichbar."""

import re


def test_menu_groups_and_links(web):
    page = web.get("/dashboard").text
    groups = re.findall(r"<summary[^>]*>([^<]+)</summary>", page)
    assert groups == ["Hosts", "Software", "Sicherheit", "Änderungen", "Bereitstellen", "Berichte", "Verwaltung"]
    nav = page.split("<nav>", 1)[1].split("</nav>", 1)[0]
    links = sorted(set(re.findall(r'href="(/[^"]*)"', nav)))
    assert "/changes" in links and "/settings/proxmox" in links and "/vms" in links
    for href in links:
        r = web.get(href)
        assert r.status_code == 200, href
        assert "<nav>" in r.text, href                       # Menü auf jeder Seite


def test_viewer_sees_no_admin_menu(app):
    from fastapi.testclient import TestClient

    from syschecker_server.security import hash_password
    app.state.db.create_user("leser", hash_password("leser-passwort-1"), "viewer")
    c = TestClient(app)
    c.post("/login", data={"username": "leser", "password": "leser-passwort-1", "next": "/"})
    page = c.get("/dashboard").text
    assert ">Verwaltung<" not in page and ">Neuer Host / Baupläne<" not in page and ">Proxmox-VMs<" in page
