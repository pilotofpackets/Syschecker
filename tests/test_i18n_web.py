"""Weboberfläche auf Englisch: Vorlagen beim Kompilieren übersetzt (webi18n), Sprache je Konto."""

import re
from fastapi.testclient import TestClient

from syschecker_server import helpcontent, i18n, web as webmod, webi18n

def _norm(t):
    t = re.sub(r"<html lang=\"\w+\"", "<html", t)
    t = re.sub(r"<option value=\"(de|en)\" ?(selected)?>", "", t)
    t = re.sub(r'/static/app-(de|en)\.js\?v=\w+', "", t)                           # Skript je Sprache
    t = re.sub(r'name="csrf[^"]*" value="[^"]*"', '', t)
    t = re.sub(r'<span class="lang-cur">(Deutsch|English)</span>', "", t)     # gewählte Sprache im Konto
    t = re.sub(r"\b(nie|never|gerade eben|just now)\b", "", t)
    t = re.sub(r"\d{1,2}\.\d{1,2}\.\d{4}|\d{4}-\d{2}-\d{2}", "", t)
    return re.sub(r"\d{2}:\d{2}(:\d{2})?|\d+ s\b|vor \d+ \w+|\d+ \w+ ago", "", t)

def test_identical_without_catalog(web, app, monkeypatch, request):
    """Ohne Übersetzungen müssen deutsche und englische Seiten gleich sein: das Umschreiben der Vorlagen
    (Platzhalter, `_keep`) ändert nichts an Logik und Formularwerten."""
    empty = i18n.Catalog({})
    monkeypatch.setattr(i18n, "catalog", lambda lang: empty if lang == "en" else None)
    monkeypatch.setattr(helpcontent.T, "get", lambda self, lang: self.de)   # Hilfetexte stehen zweisprachig im Code
    monkeypatch.setattr(webmod.templates_en.env, "i18n_table", {})
    webmod.templates_en.env.cache.clear() if webmod.templates_en.env.cache else None
    # danach: ohne Katalog kompilierte Vorlagen verwerfen, sonst bleiben sie für spätere Tests deutsch
    request.addfinalizer(lambda: webmod.templates_en.env.cache.clear() if webmod.templates_en.env.cache else None)
    db = app.state.db
    page = web.get("/dashboard").text
    nav = page.split("<nav aria-label=", 1)[1].split("</nav>", 1)[0]
    links = sorted(set(re.findall(r'href="(/[^"]*)"', nav))) + ["/account", "/users"]
    diffs = []
    for href in links:
        db.update_user("admin", language="de")
        de = web.get(href).text
        db.update_user("admin", language="en")
        en = web.get(href).text
        if _norm(de) != _norm(en):
            import difflib
            d = [l for l in difflib.unified_diff(_norm(de).splitlines(), _norm(en).splitlines(), lineterm="", n=0)][:12]
            diffs.append((href, d))
    assert not diffs, diffs[:5]


def test_language_per_account(web, app):
    """Konto auf Englisch: ganze Oberfläche englisch; leer = Standardsprache des Servers."""
    page = web.get("/dashboard").text
    assert '<html lang="de"' in page and "Übersicht" in page
    r = web.post("/account/language", data={"language": "en"}, headers={"referer": "http://testserver/hosts"},
                 follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/hosts" and "lang=en" in r.headers["set-cookie"]
    assert app.state.db.get_user("admin")["language"] == "en"
    page = web.get("/dashboard").text
    assert '<html lang="en"' in page and "Overview" in page and ">Übersicht" not in page   # (Kommentare im Skript bleiben deutsch)
    # Kontosprache schlägt den Browser
    assert "Overview" in web.get("/dashboard", headers={"Accept-Language": "de"}).text
    # zurück auf den Server-Standard; der Admin stellt ihn auf Englisch
    web.post("/account/language", data={"language": ""})
    assert "Übersicht" in web.get("/dashboard").text
    web.post("/users/settings/language", data={"language": "en"})
    assert app.state.db.get_setting("language") == "en" and "Overview" in web.get("/dashboard").text
    assert web.post("/account/language", data={"language": "fr"}).status_code == 400


def test_login_page_follows_cookie_and_browser(app):
    c = TestClient(app)
    assert "Anmelden" in c.get("/login").text
    assert "Sign in" in c.get("/login", headers={"Accept-Language": "en-US,en;q=0.9"}).text
    c.cookies.set("lang", "en")
    assert "Sign in" in c.get("/login").text


def test_translator_attributes_and_scripts():
    """Tooltips an Inline-Tags, Attribute in Tags mit {% if %}, angezeigte Wörter in Skripten – Vergleiche bleiben."""
    from jinja2 import DictLoader, Environment
    env = Environment(loader=DictLoader({
        "a.html": '<p>Text <a href="/x" title="Öffnet das Terminal">hier</a></p>',
        "b.html": '<a class="x" {% if l %}href="{{ l }}"{% endif %} title="Speichern">x</a>',
        "c.html": '<script>b.textContent = ok ? "kopiert ✓" : "pausiert"; '
                  'if (["fertig", "pausiert"].indexOf(s) >= 0) {}</script>',
    }), autoescape=True, extensions=[webi18n.TranslateExtension])
    env.i18n_table = {"Text [[0]]hier[[1]]": "Text [[0]]here[[1]]", "Öffnet das Terminal": "Opens the terminal",
                      "Speichern": "Save", "kopiert ✓": "copied ✓", "pausiert": "paused", "fertig": "done"}
    env.filters["_keep"] = webi18n.keep
    assert env.get_template("a.html").render() == '<p>Text <a href="/x" title="Opens the terminal">here</a></p>'
    assert 'title="Save"' in env.get_template("b.html").render(l="/y")
    js = env.get_template("c.html").render()
    assert '"copied ✓" : "paused"' in js and '["fertig", "pausiert"]' in js
