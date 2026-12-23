"""Schnelle Seiten: ausgelagertes Skript, Zwischenspeichern, gzip (assets.py)."""

import re

import pytest
from fastapi.testclient import TestClient

from syschecker_server import assets

BIG = "x" * 5000


def src(html):
    return re.search(r'<script src="(/static/app-[^"]+)"', html).group(1)


def test_pages_only_reference_script_and_style(web):
    page = web.get("/dashboard").text
    assert "SC.fields = " not in page and len(page) < 40_000
    r = web.get(src(page))
    assert r.status_code == 200 and "window.__scBase = true" in r.text and "{{" not in r.text and "{%" not in r.text
    assert r.headers["content-type"].startswith("text/javascript")


def test_versioned_files_are_cached_others_revalidated(web):
    page = web.get("/dashboard").text
    css = re.search(r'href="(/static/style\.css\?v=[^"]+)"', page).group(1)
    for url in (src(page), css):
        r = web.get(url)
        assert "immutable" in r.headers["cache-control"], url
        assert "cookie" not in r.headers.get("vary", "").lower()              # sonst speichert der Browser je Cookie
        assert web.get(url, headers={"If-None-Match": r.headers["etag"]}).status_code == 304
        assert web.get(url.split("?")[0]).headers["cache-control"] == "no-cache"
        assert web.get(url.split("?")[0] + "?v=alt").headers["cache-control"] == "no-cache"
    assert web.get("/static/app-xx.js").status_code == 404


def test_script_follows_the_language(web):
    de, en = src(web.get("/dashboard").text), src(web.get("/dashboard?lang=en").text)
    assert "app-de.js" in de and "app-en.js" in en and web.get(de).text != web.get(en).text


def test_login_page_works_without_session(client):
    assert client.get(src(client.get("/login").text)).status_code == 200


@pytest.fixture
def squeeze():
    """Kleine App hinter der Kompression."""
    async def app(scope, receive, send):
        kind, body, status = {"/page": ("text/html", BIG, 200), "/small": ("text/html", "klein", 200),
                              "/css": ("text/css", BIG, 200), "/png": ("image/png", BIG, 200),
                              "/err": ("text/html", BIG, 500), "/sse": ("text/event-stream", BIG, 200)}[scope["path"]]
        headers = [(b"content-type", kind.encode()), (b"etag", b'"a"')]
        if scope["path"] != "/sse":
            headers.append((b"content-length", str(len(body)).encode()))
        await send({"type": "http.response.start", "status": status, "headers": headers})
        await send({"type": "http.response.body", "body": body[:2000].encode(), "more_body": True})
        await send({"type": "http.response.body", "body": body[2000:].encode()})
    return lambda base="http://t": TestClient(assets.Compress(app), base_url=base)


def test_gzip_what_and_what_not(squeeze):
    c = squeeze()
    r = c.get("/page")
    assert r.headers["content-encoding"] == "gzip" and int(r.headers["content-length"]) < 200 and r.text == BIG
    assert r.headers["etag"] == 'W/"a"' and "Accept-Encoding" in r.headers["vary"]
    for path in ("/small", "/png", "/err", "/sse"):
        assert "content-encoding" not in c.get(path).headers, path
    assert "content-encoding" not in c.get("/page", headers={"Accept-Encoding": "identity"}).headers


def test_no_gzip_for_pages_requested_by_foreign_sites(squeeze):
    """BREACH: Aus der Länge komprimierter Seiten lässt sich nur lesen, wenn eine fremde Seite sie auslösen kann."""
    c = squeeze("https://t")
    cookie = {"Cookie": "sc=1"}
    assert "content-encoding" not in c.get("/page", headers=cookie).headers                 # Herkunft unbekannt
    for site, on in (("cross-site", False), ("same-site", False), ("same-origin", True), ("none", True)):
        got = c.get("/page", headers={**cookie, "Sec-Fetch-Site": site}).headers
        assert ("content-encoding" in got) == on, site
        assert "content-encoding" in c.get("/css", headers={**cookie, "Sec-Fetch-Site": site}).headers   # kein Geheimnis
