"""Eingebaute Hilfe: Erklärung je Seite (Knopf ❓ / Taste ?), Hilfe-Center /help, Begriffe, häufige Fragen."""

import re

from fastapi.testclient import TestClient

from syschecker_server import helpcontent
from syschecker_server.security import hash_password


def _nav_links(page: str) -> list[str]:
    nav = page.split('<nav aria-label="Hauptmenü"', 1)[1].split("</nav>", 1)[0]
    return sorted(set(re.findall(r'href="(/[^"#?]*)"', nav)))


def test_every_menu_entry_has_help(web):
    links = _nav_links(web.get("/dashboard").text)
    assert "/help" in links and "/jobs" in links and len(links) > 50
    missing = [href for href in links if not helpcontent.key_for(href)]
    assert not missing, missing
    for key, page in helpcontent.PAGES.items():                 # Inhalt vollständig, beide Sprachen
        assert page.area in helpcontent.AREAS, key
        for t in (page.title, page.what, *page.steps, *page.tips, *(l for l, _ in page.links)):
            assert t.de.strip() and t.en.strip(), (key, t)
        assert all(term in helpcontent.GLOSSARY for term in page.terms), key


def test_key_for_prefixes():
    assert helpcontent.key_for("/") == helpcontent.key_for("/servers") == "/servers"
    assert helpcontent.key_for("/hosts/12") == "/hosts/"
    assert helpcontent.key_for("/jobs/5") == "/jobs"
    assert helpcontent.key_for("/settings/backup/download") == "/settings/backup"
    assert helpcontent.key_for("/nirgends") is None
    assert helpcontent.for_path("/vms", "en")["title"] == "Virtual machines"


def test_drawer_on_every_page(web):
    page = web.get("/jobs").text
    assert 'id="dlg-help"' in page and 'data-open="dlg-help"' in page and 'aria-keyshortcuts="?"' in page
    assert "So gehst du vor" not in page                       # Inhalt kommt erst beim Öffnen
    drawer = web.get("/help/panel", params={"path": "/jobs"}).text
    assert ">Jobs</h2>" in drawer and "So gehst du vor" in drawer and "Wartungsfenster" in drawer
    assert 'href="/help"' in drawer and 'href="/setup"' in drawer           # Admin: auch die Einrichtung
    assert "<html" not in drawer
    en = web.get("/help/panel", params={"path": "/jobs/12", "lang": "en"}).text
    assert "How to do it" in en and "Maintenance window" in en and "So gehst du vor" not in en
    none = web.get("/help/panel", params={"path": "/gibt-es-nicht"}).text
    assert "keine eigene Erklärung" in none


def test_help_center(web, app):
    page = web.get("/help")
    assert page.status_code == 200
    t = page.text
    for s in ("Erste Schritte", "Was die Farben bedeuten", "Die Bereiche im Menü", "Begriffe von A bis Z",
              "Häufige Fragen", "3-2-1-Regel", "Wie nehme ich die erste Maschine auf?", "Einrichtung:", "Verwaltung"):
        assert s in t, s
    en = web.get("/help?lang=en").text
    for s in ("First steps", "What the colors mean", "Terms from A to Z", "How do I add the first machine?",
              "3-2-1 rule", "Administration"):
        assert s in en, s
    assert "Häufige Fragen" not in en and "Wie nehme ich" not in en
    # Betrachter: keine Verwaltung, kein Hinweis auf die Einrichtung
    app.state.db.create_user("vera", hash_password("langes-passwort-1"), "viewer")
    c = TestClient(app)
    assert c.post("/login", data={"username": "vera", "password": "langes-passwort-1", "next": "/"},
                  follow_redirects=False).status_code == 303
    v = c.get("/help").text
    assert "Benutzer & Rollen" not in v and "Einrichtung:" not in v and "Grundschutz" in v
    assert 'href="/setup"' not in c.get("/help/panel", params={"path": "/"}).text


def test_help_links_lead_somewhere(web):
    hrefs = {h for _, _, h in helpcontent.FAQ if h} | {h for _, _, h in helpcontent.START}
    hrefs |= {h for p in helpcontent.PAGES.values() for _, h in p.links}
    for h in sorted(hrefs):
        assert web.get(h).status_code == 200, h


def test_package_catalog_creates_in_drawers(web):
    page = web.get("/package-catalog").text
    assert 'data-open="dlg-pkg-new"' in page and '<dialog class="drawer" id="dlg-pkg-new"' in page
    assert 'id="dlg-win-new"' in page and 'id="dlg-pkg-import"' in page
    assert web.post("/package-catalog", data={"name": "htop", "label": "Prozessmonitor"}).status_code == 200
    assert "htop" in web.get("/package-catalog").text
