"""Zeiten in der Zeitzone des Benutzers: Konto → Browser-Cookie → Server."""

from datetime import datetime
from zoneinfo import ZoneInfo

from syschecker_server import usertz

TS = 1783944000            # 2026-07-13 12:00 UTC (Sommerzeit: Berlin 14:00, New York 08:00)


def test_resolution_order(web, app):
    db = app.state.db
    page = web.get("/account").text
    assert 'action="/account/timezone"' in page and "Europe/Berlin" in page        # Server-Standard
    web.cookies.set("syschecker_tz", "America/New_York")
    assert "Zeiten: America/New_York (" in web.get("/account").text              # automatisch: Browser
    web.cookies.set("syschecker_tz", "Asia%2FTokyo")                             # so kodiert schreibt ihn base.html
    assert "Zeiten: Asia/Tokyo (" in web.get("/account").text
    web.cookies.set("syschecker_tz", "America%2FNew_York")
    r = web.post("/account/timezone", data={"timezone": "Europe/Berlin"}, follow_redirects=False)
    assert r.status_code == 303
    user = db.one("SELECT username, timezone FROM users WHERE timezone != ''")
    assert user["timezone"] == "Europe/Berlin"
    page = web.get("/account").text
    assert "Zeiten: Europe/Berlin (CE" in page                                    # Konto schlägt Browser
    bad = web.post("/account/timezone", data={"timezone": "Mars/Olympus"}, follow_redirects=False)
    assert "err=" in bad.headers["location"]
    web.post("/account/timezone", data={"timezone": ""})
    assert db.one("SELECT timezone FROM users WHERE username = ?", (user["username"],))["timezone"] == ""


def test_dt_filter_uses_current_zone():
    tok = usertz.set_current(ZoneInfo("Europe/Berlin"))
    try:
        assert usertz.fmt(TS) == "13.07.2026 14:00"
    finally:
        usertz.reset(tok)
    tok = usertz.set_current(ZoneInfo("America/New_York"))
    try:
        assert usertz.fmt(TS) == "13.07.2026 08:00"
        assert usertz.label().startswith("America/New_York (")
    finally:
        usertz.reset(tok)
    assert usertz.fmt(None) == "–" and not usertz.valid("../etc/passwd") and usertz.valid("Europe/Berlin")
    assert datetime.fromtimestamp(TS, ZoneInfo("UTC")).hour == 12


def test_page_shows_times_in_account_zone(web, app):
    db = app.state.db
    db.execute("UPDATE users SET last_login = ?", (TS,))
    web.post("/account/timezone", data={"timezone": "America/New_York"})
    assert "13.07.2026 08:00" in web.get("/users").text
    web.post("/account/timezone", data={"timezone": "Europe/Berlin"})
    assert "13.07.2026 14:00" in web.get("/users").text


def test_api_account_timezone(app, api):
    from test_api_admin import user_with_token
    otto = user_with_token(app, api, "otto", "operator")
    r = otto.patch("/api/v1/account", json={"timezone": "Europe/Berlin"})
    assert r.status_code == 200 and r.json()["timezone"] == "Europe/Berlin"
    assert otto.patch("/api/v1/account", json={"timezone": "Nope/Nowhere"}).status_code == 400
    acc = otto.get("/api/v1/account").json()
    assert acc["timezone"] == "Europe/Berlin" and acc["effective_timezone"] == "Europe/Berlin"
