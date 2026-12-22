"""Handbuch im Produkt: alle Anleitungen da, Links und Sprungmarken stimmen, Rollen, keine Verweise auf Dateien."""

import re
from pathlib import Path
from urllib.parse import unquote

import pytest

from syschecker_server import helpcontent, manuals

ROOT = Path(__file__).resolve().parents[1]
FILES = sorted({f for m in manuals.MANUALS.values() for f in (m.de, m.en) if f})
INTERN = {"abnahme.md", "angriffsflaeche.md", "sicherheitstest.md"}        # nur für die Entwicklung


def ids(rel):
    return set(re.findall(r'id="([^"]+)"', manuals._render(rel)[0]))


@pytest.mark.parametrize("rel", FILES)
def test_links_and_anchors(rel):
    html, _ = manuals._render(rel)
    assert html, rel
    assert "<script" not in html and "English:" not in html and not re.search(r">[^<]*\.md</a>", html.replace("CHANGELOG.md", ""))
    for href in map(unquote, re.findall(r'href="([^"]+)"', html)):
        if href.startswith("#"):
            assert href[1:] in ids(rel), (rel, href)
        elif href.startswith("/help/handbuch/"):
            slug, _, frag = href[len("/help/handbuch/"):].partition("#")
            m = manuals.MANUALS[slug]
            assert not frag or any(frag in ids(f) for f in (m.de, m.en) if f), (rel, href)
        else:
            assert href == "/about" or href.startswith("http"), (rel, href)


def test_every_doc_is_in_the_manual():
    have = {Path(f).name for m in manuals.MANUALS.values() for f in (m.de,)}
    missing = {p.name for p in (ROOT / "docs").glob("*.md")} - have - INTERN
    assert not missing, f"in manuals.py aufnehmen: {missing}"


def test_page_links_in_ui_exist():
    """Verweise der Oberfläche: Handbuch-Seite und Sprungmarke gibt es, auf .md-Dateien verweist nichts mehr."""
    for p in (ROOT / "server" / "syschecker_server" / "templates").glob("*.html"):
        text = p.read_text(encoding="utf-8")
        assert not re.search(r"docs/[\w-]+\.md|(INSTALL|README)\.md", text), p.name
        for slug, frag in re.findall(r'/help/handbuch/([\w-]+)(?:#([^"]+))?"', text):
            assert slug in manuals.MANUALS, (p.name, slug)
            assert not frag or frag in ids(manuals.MANUALS[slug].de), (p.name, slug, frag)
    assert set(manuals.FOR_PAGE) <= set(helpcontent.PAGES) and set(manuals.FOR_PAGE.values()) <= set(manuals.MANUALS)


def test_pages(web):
    page = web.get("/help").text
    assert 'id="h-manuals"' in page and 'href="/help/handbuch/git"' in page
    for slug, m in manuals.MANUALS.items():
        r = web.get(f"/help/handbuch/{slug}")
        assert r.status_code == 200 and f"<h1>{m.title.get('de')}" in re.sub(r"<h1[^>]*>\s*", "<h1>", r.text), slug
        assert r.text.count("<h1") == 1, slug
    assert web.get("/help/handbuch/gibtsnicht").status_code == 404
    panel = web.get("/help/panel?path=/git").text
    assert 'href="/help/handbuch/git"' in panel


def test_english(app, web):
    """Englische Oberfläche: Text der Anleitung bleibt, wie er ist (nicht durch die Übersetzung – die bräuchte Minuten)."""
    app.state.db.set_setting("language", "en")
    for slug in ("installation", "git"):
        page = web.get(f"/help/handbuch/{slug}").text
        doc = manuals.page(slug, "en")
        assert "← Manuals<" in page and "<summary>Content<" in page and doc["html"] in page and all(t["text"] in page for t in doc["toc"])
    assert "only available in German" in page
    en = manuals.page("proxmox", "en")
    assert en["lang"] == "en" and not en["only_german"]
    de = manuals.page("git", "en")
    assert de["only_german"] and de["lang"] == "de"


def test_roles():
    assert not manuals.allowed("sicherheit", "viewer") and manuals.allowed("sicherheit", "admin")
    assert all(d["slug"] != "standby" for g in manuals.index("de", "operator") for d in g["items"])
    assert manuals.link_for_page("/settings/update", "de", "viewer") is None


def test_packaged():
    """Paket und Docker-Abbild bringen die Dateien mit."""
    py = (ROOT / "pyproject.toml").read_text()
    assert '"share/syschecker/docs" = ["docs/*.md"]' in py and "docs/en/*.md" in py
    docker = (ROOT / "Dockerfile").read_text()
    assert "COPY docs ./docs" in docker and "INSTALL.md" in docker
    assert not re.search(r"^docs/?$|^\*\.md$", (ROOT / ".dockerignore").read_text(), re.M)
