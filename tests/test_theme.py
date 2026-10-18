"""Hell/Dunkel-Modus: Auswahl je Benutzer (Web und API), Cookie für die Anmeldeseite, sichere Rückleitung."""

from fastapi.testclient import TestClient


def test_theme_switch_per_user(app, web):
    page = web.get("/").text
    assert "<html lang=\"de\">" in page and ">dunkel</option>" in page                  # Standard: wie das System
    r = web.post("/account/theme", data={"theme": "dark"}, headers={"referer": "http://testserver/hosts?x=1"},
                 follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/hosts?x=1" and "theme=dark" in r.headers["set-cookie"]
    assert '<html lang="de" data-theme="dark">' in web.get("/").text
    assert app.state.db.get_user("admin")["theme"] == "dark"
    r = web.post("/account/theme", data={"theme": "light"}, headers={"referer": "https://evil.example//x"},
                 follow_redirects=False)
    assert r.headers["location"] == "/"                                          # nie auf fremde Seiten
    assert 'data-theme="light"' in web.get("/").text
    assert web.post("/account/theme", data={"theme": "pink"}).status_code == 400
    anon = TestClient(app)
    anon.cookies.set("theme", "dark")
    assert 'data-theme="dark"' in anon.get("/login").text                       # Anmeldeseite per Cookie


def test_theme_via_api_and_css(app, client):
    import time
    tok = app.state.db.create_api_token("admin", "test", "admin", int(time.time()) + 3600)
    c = TestClient(app)
    c.headers["Authorization"] = f"Bearer {tok}"
    assert c.get("/api/v1/account").json()["theme"] == ""
    assert c.patch("/api/v1/account", json={"theme": "dark"}).json()["theme"] == "dark"
    assert c.get("/api/v1/account").json()["theme"] == "dark"
    assert c.patch("/api/v1/account", json={"theme": "lila"}).status_code == 400
    css = client.get("/static/style.css").text
    assert ':root[data-theme="dark"]' in css and ':root:not([data-theme="light"])' in css
    assert "var(--win-bg)" in css and "color-scheme: dark" in css
