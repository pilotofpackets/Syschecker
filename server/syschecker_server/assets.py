"""Stil und Skript der Oberfläche: einmal laden, im Browser behalten – und Antworten komprimieren.

- ``/static/style.css?v=<Inhalt>`` und ``/static/app-<sprache>.js?v=<Inhalt>``: Die Adresse ändert sich mit dem Inhalt,
  deshalb darf der Browser sie ein Jahr lang behalten. Nach einem Update zeigen die Seiten auf die neue Adresse.
- Das Skript steht in ``templates/_app_js.html`` und wird wie jede Vorlage übersetzt.
- ``Compress`` packt Text (HTML, CSS, Skripte, JSON) mit gzip.
"""

from __future__ import annotations

import gzip
import hashlib
import re
from functools import lru_cache
from pathlib import Path
from urllib.parse import parse_qs

from fastapi import APIRouter
from fastapi.responses import Response
from fastapi.staticfiles import StaticFiles
from starlette.datastructures import Headers, MutableHeaders
from starlette.requests import Request

from . import __version__, i18n

STATIC = Path(__file__).parent / "static"
FOREVER = "public, max-age=31536000, immutable"
CHECK = "no-cache"                        # behalten, aber jedes Mal nachfragen (ETag)
_SCRIPT = re.compile(r"<script>\n?(.*)</script>", re.S)
router = APIRouter(include_in_schema=False)


def _version(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()[:10]


@lru_cache(maxsize=1)
def css_version() -> str:
    try:
        return _version((STATIC / "style.css").read_bytes())
    except OSError:
        return __version__


@lru_cache(maxsize=len(i18n.LANGS))
def app_js(lang: str) -> tuple[bytes, str]:
    """Skript der Oberfläche in dieser Sprache und seine Version."""
    from .web import templates, templates_en
    env = (templates_en if lang == "en" else templates).env
    data = _SCRIPT.search(env.get_template("_app_js.html").render()).group(1).encode("utf-8")
    return data, _version(data)


def app_js_url(lang: str) -> str:
    lang = lang if lang in i18n.LANGS else i18n.DEFAULT
    return f"/static/app-{lang}.js?v={app_js(lang)[1]}"


@router.get("/static/app-{lang}.js")
def app_script(request: Request, lang: str, v: str = ""):
    if lang not in i18n.LANGS:
        return Response(status_code=404)
    data, version = app_js(lang)
    headers = {"ETag": f'"{version}"', "Cache-Control": FOREVER if v == version else CHECK}
    if version in request.headers.get("if-none-match", ""):
        return Response(status_code=304, headers=headers)
    return Response(data, media_type="text/javascript", headers=headers)


class Static(StaticFiles):
    async def get_response(self, path: str, scope):
        response = await super().get_response(path, scope)
        asked = parse_qs(scope.get("query_string", b"").decode("latin-1")).get("v", [""])[0]
        response.headers["Cache-Control"] = FOREVER if path == "style.css" and asked == css_version() else CHECK
        return response


class Compress:
    """gzip für Text. Seiten und JSON enthalten Geheimnisse: Könnte eine fremde Seite Anfragen mit eigenem Text auslösen
    und die Länge der verschlüsselten Antwort messen, ließen sie sich erraten (BREACH). Deshalb wird über HTTPS nur
    gepackt, was der Browser als eigene Anfrage kennzeichnet (Sec-Fetch-Site) oder was ohne Cookie kommt (App, Skripte).
    Datenströme (Live-Ansicht, Downloads) bleiben unberührt."""

    PUBLIC = ("text/css", "text/javascript", "application/javascript", "image/svg+xml")
    PRIVATE = ("text/html", "application/json")
    MIN, MAX = 1024, 16 * 1024 * 1024

    def __init__(self, app):
        self.app = app

    @staticmethod
    def _own_request(scope, headers: Headers) -> bool:
        site = headers.get("sec-fetch-site")
        if site:
            return site in ("same-origin", "none")
        plain = scope.get("scheme") == "http" and headers.get("x-forwarded-proto", "http") == "http"
        return plain or "cookie" not in headers

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http" or scope["method"] == "HEAD":
            return await self.app(scope, receive, send)
        request = Headers(scope=scope)
        if "gzip" not in request.get("accept-encoding", ""):
            return await self.app(scope, receive, send)
        start, parts = None, []

        async def packed(message):
            nonlocal start
            if message["type"] == "http.response.start":
                headers = MutableHeaders(raw=message["headers"])
                kind = headers.get("content-type", "").split(";")[0].strip()
                if kind in self.PUBLIC or kind in self.PRIVATE:
                    headers.add_vary_header("Accept-Encoding")
                    size = int(headers.get("content-length") or 0)        # ohne Länge: Datenstrom, nicht aufhalten
                    if message["status"] == 200 and "content-encoding" not in headers and self.MIN <= size <= self.MAX \
                            and (kind in self.PUBLIC or self._own_request(scope, request)):
                        start = message
                        return
            elif start is not None and message["type"] == "http.response.body":
                parts.append(message.get("body", b""))
                if message.get("more_body"):
                    return
                body = gzip.compress(b"".join(parts), compresslevel=5, mtime=0)
                headers = MutableHeaders(raw=start["headers"])
                headers["Content-Encoding"], headers["Content-Length"] = "gzip", str(len(body))
                if headers.get("etag", "").startswith('"'):
                    headers["ETag"] = "W/" + headers["etag"]              # gepackt ist nicht mehr Byte für Byte gleich
                if "accept-ranges" in headers:
                    del headers["accept-ranges"]
                await send(start)
                return await send({"type": "http.response.body", "body": body})
            await send(message)
        await self.app(scope, receive, packed)
