"""Sprache der API-Antworten: Deutsch (Quelle) oder Englisch.

Der Server erzeugt seine Texte auf Deutsch (Fehlermeldungen, Bezeichnungen, Meldungen im Feed, Begründungen …).
Fragt ein Client mit `Accept-Language: en` (oder `?lang=en`), übersetzt die Middleware die Texte der JSON-Antwort
anhand von `locale/en.json`:

- `strings`: feste Texte („Benutzer nicht gefunden“ → „User not found“)
- `patterns`: Texte mit Platzhaltern aus f-Strings („Zertifikat {0} läuft in {1} Tag(en) ab ({2})“); die
  eingesetzten Werte bleiben, sind sie selbst feste Texte, werden sie mit übersetzt

Nicht übersetzt werden Werte unter Schlüsseln, die Kennungen tragen (Name, Status, Art, Pfade …) – die App vergleicht
damit und schickt sie zurück. Für deutsche Zustände („geplant“, „läuft“) steht die Übersetzung daneben in
`status_label` bzw. `state_label`. Unbekannte Texte bleiben unverändert (also deutsch); `tools/i18n_check.py` findet sie.
Agent-Pfade, Downloads (CSV, PDF, Skripte) und die Weboberfläche bleiben deutsch.
"""

from __future__ import annotations

import json
import re
from contextvars import ContextVar
from functools import lru_cache
from pathlib import Path

LANGS = ("de", "en")
DEFAULT = "de"
LOCALE_DIR = Path(__file__).parent / "locale"

_lang: ContextVar[str] = ContextVar("syschecker_lang", default=DEFAULT)

# Werte unter diesen Schlüsseln sind Kennungen oder Daten, keine Anzeigetexte
IDENT_KEYS = frozenset({
    "id", "key", "keys", "name", "names", "hostname", "hostnames", "fqdn", "kind", "type", "status", "state", "role",
    "method", "source", "category", "stage", "mode", "action", "event", "value", "path", "paths", "pattern",
    "patterns", "package", "packages", "username", "user", "users", "created_by", "updated_by", "group", "groups",
    "team", "tag", "tags", "profile", "original", "os_id", "severity", "edition", "cluster", "node", "storage", "url",
    "email", "ip", "mac", "script", "command", "cmd", "unit", "service", "iface", "interface", "branch", "ref", "sha",
    "secret", "token", "prefix", "otpauth_uri", "recovery_codes", "params", "plan", "install", "facts", "output",
    "raw", "csv", "repo", "clone_url", "remote", "version", "versions", "serial", "model", "vendor", "location",
    "contact", "kernel", "arch", "pkg_manager", "theme", "platform", "device_name", "apns_token", "events_enabled",
    "route_mode", "default_route", "upid", "snapname", "snapshot", "template", "target", "dest", "filename",
})

_WORD = re.compile(r"[A-Za-zÄÖÜäöüß][\wÄÖÜäöüß-]{3,}")
_PLACEHOLDER = re.compile(r"\{(\d+)\}")


def pick(accept_language: str | None, query_lang: str | None = None) -> str:
    """Sprache aus `?lang=` bzw. dem ersten passenden Eintrag von `Accept-Language` (Standard: Deutsch)."""
    if query_lang and query_lang[:2].lower() in LANGS:
        return query_lang[:2].lower()
    best, best_q = DEFAULT, -1.0
    for i, part in enumerate((accept_language or "").split(",")):
        tag, _, params = part.strip().partition(";")
        code = tag.strip()[:2].lower()
        if code not in LANGS:
            continue
        q = 1.0
        for p in params.split(";"):
            k, _, v = p.strip().partition("=")
            if k == "q":
                try:
                    q = float(v)
                except ValueError:
                    q = 0.0
        q -= i * 1e-3                                  # gleiche Gewichtung: Reihenfolge entscheidet
        if q > best_q:
            best, best_q = code, q
    return best


def current() -> str:
    return _lang.get()


def set_current(lang: str):
    return _lang.set(lang if lang in LANGS else DEFAULT)


class Catalog:
    def __init__(self, data: dict):
        self.strings: dict[str, str] = dict(data.get("strings") or {})
        self.patterns: list[tuple[re.Pattern, str, int]] = []
        self.index: dict[str, list[int]] = {}
        self._cache: dict[str, str] = {}
        for src, dst in sorted((data.get("patterns") or {}).items(), key=lambda kv: -len(kv[0])):
            literal = _PLACEHOLDER.sub("\x00", src)
            words = [w for w in _WORD.findall(literal.replace("\x00", " "))]
            if not words:
                continue
            parts = re.split(r"(\{\d+\})", src)
            rx = "".join(f"(?P<p{m.group(1)}>.+?)" if (m := _PLACEHOLDER.fullmatch(p)) else re.escape(p.replace(
                "{{", "{").replace("}}", "}")) for p in parts if p)
            try:
                compiled = re.compile(rx, re.S)
            except re.error:                           # derselbe Platzhalter zweimal – kommt nicht vor
                continue
            n = len(self.patterns)
            self.patterns.append((compiled, dst, len(literal.replace("\x00", ""))))
            self.index.setdefault(max(words, key=len), []).append(n)

    def exact(self, text: str) -> str | None:
        return self.strings.get(text)

    def translate(self, text: str) -> str:
        if not text or len(text) < 2:
            return text
        hit = self.strings.get(text)
        if hit is not None:
            return hit
        if not _WORD.search(text):
            return text
        hit = self._cache.get(text)
        if hit is None:
            hit = self._translate(text)
            if len(self._cache) > 20000:                     # gleiche Texte wiederholen sich (Gründe, Meldungen)
                self._cache.clear()
            self._cache[text] = hit
        return hit

    def _translate(self, text: str) -> str:
        hit = self._pattern(text)
        if hit is not None:
            return hit
        for sep in ("\n", "; ", " · "):
            if sep in text:
                parts = text.split(sep)
                done = [self.translate(p) for p in parts]
                if done != parts:
                    return sep.join(done)
        return text

    def _pattern(self, text: str) -> str | None:
        candidates: set[int] = set()
        for w in set(_WORD.findall(text)):
            candidates.update(self.index.get(w, ()))
        best: tuple[int, str] | None = None
        for n in candidates:
            rx, dst, weight = self.patterns[n]
            m = rx.fullmatch(text)
            if m and (best is None or weight > best[0]):
                values = {k[1:]: self.strings.get(v, v) for k, v in m.groupdict().items()}
                try:
                    out = _PLACEHOLDER.sub(lambda g: values.get(g.group(1), g.group(0)), dst)
                except (KeyError, IndexError):
                    continue
                best = (weight, out)
        return best[1] if best else None


@lru_cache(maxsize=None)
def catalog(lang: str) -> Catalog | None:
    if lang == DEFAULT:
        return None
    path = LOCALE_DIR / f"{lang}.json"
    if not path.exists():
        return None
    return Catalog(json.loads(path.read_text(encoding="utf-8")))


def t(text: str, lang: str | None = None) -> str:
    """Einen Text in die Sprache der Anfrage (bzw. `lang`) bringen."""
    cat = catalog(lang or current())
    return cat.translate(text) if cat and isinstance(text, str) else text


def translate(obj, lang: str | None = None):
    """JSON-Daten übersetzen (Werte unter Kennungs-Schlüsseln bleiben unverändert)."""
    cat = catalog(lang or current())
    return _walk(obj, cat) if cat else obj


# Zustände mit deutschen Kennungen („geplant“, „läuft“ …): der Wert bleibt, daneben kommt `<schlüssel>_label`
LABEL_KEYS = ("status", "state")


def _walk(obj, cat: Catalog):
    if isinstance(obj, str):
        return cat.translate(obj)
    if isinstance(obj, list):
        return [_walk(v, cat) for v in obj]
    if isinstance(obj, dict):
        out = {}
        for k, v in obj.items():
            if isinstance(k, str) and (k in IDENT_KEYS or k.endswith("_id")):
                out[k] = v
                if k in LABEL_KEYS and isinstance(v, str) and f"{k}_label" not in obj:
                    label = cat.exact(v)
                    if label is not None:
                        out[f"{k}_label"] = label
            else:
                out[k] = _walk(v, cat)
        return out
    return obj


# --------------------------------------------------------------------------
# Middleware
# --------------------------------------------------------------------------

def applies(path: str) -> bool:
    return path.startswith("/api/") and not path.startswith("/api/v1/agent/")


async def middleware(request, call_next):
    """Sprache der Anfrage merken; JSON-Antworten der API übersetzen."""
    from starlette.responses import Response
    lang = pick(request.headers.get("accept-language"), request.query_params.get("lang")) \
        if applies(request.url.path) else DEFAULT
    token = set_current(lang)
    try:
        response = await call_next(request)
    finally:
        _lang.reset(token)
    if not applies(request.url.path):
        return response
    response.headers["Content-Language"] = lang
    vary = response.headers.get("vary")
    response.headers["Vary"] = f"{vary}, Accept-Language" if vary else "Accept-Language"
    if lang == DEFAULT or not (response.headers.get("content-type") or "").startswith("application/json"):
        return response
    body = b"".join([chunk async for chunk in response.body_iterator])
    try:
        data = translate(json.loads(body), lang)
    except ValueError:
        data = None
    headers = {k: v for k, v in response.headers.items() if k.lower() != "content-length"}
    if data is None:
        return Response(body, status_code=response.status_code, headers=headers)
    return Response(json.dumps(data, ensure_ascii=False).encode("utf-8"), status_code=response.status_code,
                    headers=headers, media_type="application/json")
