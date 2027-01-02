"""Zwei Sprachen für alles, was der Server ausgibt: Deutsch (Quelle) und Englisch.

Der Server erzeugt seine Texte auf Deutsch. `locale/en.json` enthält die englischen Fassungen:

- `strings`: feste Texte („Benutzer nicht gefunden“ → „User not found“)
- `patterns`: Texte mit Platzhaltern aus f-Strings („Zertifikat {0} läuft in {1} Tag(en) ab ({2})“); die
  eingesetzten Werte bleiben, sind sie selbst feste Texte, werden sie mit übersetzt

Welche Sprache gilt (`resolve`): `?lang=` → App/Skript mit Token und `Accept-Language` → Sprache des Kontos →
(nicht angemeldet) Cookie bzw. Browser → Standardsprache des Servers. Benachrichtigungen an Kanäle und Dateien für
Maschinen ohne Benutzer nehmen die Standardsprache (`default_language`).

API: Die Middleware übersetzt die Texte der JSON-Antworten. Nicht übersetzt werden Werte unter Schlüsseln, die
Kennungen tragen (Name, Status, Art, Pfade …) – Clients vergleichen damit und schicken sie zurück. Für deutsche
Kennungen („geplant“, „physisch“, „eingebaut“) steht die Übersetzung daneben in `<schlüssel>_label` (LABEL_KEYS).
Weboberfläche: `webi18n.py`. Unbekannte Texte bleiben deutsch; `tools/i18n_check.py` findet sie.
"""

from __future__ import annotations

import json
import os
import re
from contextlib import contextmanager
from contextvars import ContextVar
from functools import lru_cache
from pathlib import Path

LANGS = ("de", "en")
DEFAULT = "de"
LOCALE_DIR = Path(__file__).parent / "locale"
LANG_COOKIE = "lang"
NAMES = {"de": "Deutsch", "en": "English"}

_lang: ContextVar[str] = ContextVar("syschecker_lang", default=DEFAULT)

# Werte unter diesen Schlüsseln sind Kennungen oder Daten, keine Anzeigetexte
IDENT_KEYS = frozenset({
    "id", "key", "keys", "name", "names", "hostname", "hostnames", "fqdn", "kind", "type", "status", "state", "role",
    "method", "source", "category", "stage", "mode", "action", "event", "value", "path", "paths", "pattern",
    "patterns", "package", "packages", "username", "user", "users", "created_by", "updated_by", "group", "groups",
    "team", "tag", "tags", "profile", "original", "os_id", "severity", "edition", "cluster", "node", "storage", "url",
    "email", "ip", "mac", "script", "command", "cmd", "unit", "service", "iface", "interface", "branch", "ref", "sha",
    "secret", "token", "prefix", "otpauth_uri", "recovery_codes", "params", "plan", "install", "facts", "language",
    "raw", "csv", "repo", "clone_url", "remote", "version", "versions", "serial", "model", "vendor", "supplier", "location",
    "contact", "kernel", "arch", "pkg_manager", "theme", "platform", "device_name", "apns_token", "events_enabled",
    "route_mode", "default_route", "upid", "snapname", "snapshot", "template", "target", "dest", "filename",
    "comment", "diff", "key_lines", "sudo_rule",          # fremder Text, Dateiinhalte
})

_WORD = re.compile(r"[A-Za-zÄÖÜäöüß][\wÄÖÜäöüß-]{3,}")
_SHORT = re.compile(r"[A-Za-zÄÖÜäöüß]{2,}")      # Muster nur aus kurzen Wörtern („{0} um {1} Uhr“, „{0} auf {1}“)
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


def explicit(accept_language: str | None) -> str | None:
    """Wie `pick`, aber None, wenn der Header keine der beiden Sprachen nennt."""
    if not accept_language or not any(part.strip()[:2].lower() in LANGS for part in accept_language.split(",")):
        return None
    return pick(accept_language)


def default_language(db) -> str:
    """Standardsprache des Servers (Verwaltung → Benutzer bzw. SYSCHECKER_LANGUAGE)."""
    value = (db.get_setting("language") if db is not None else "") or os.environ.get("SYSCHECKER_LANGUAGE", "")
    value = (value or "").strip()[:2].lower()
    return value if value in LANGS else DEFAULT


def user_language(db, user) -> str:
    """Sprache eines Kontos (Zeile/dict oder Benutzername); leer = Standardsprache des Servers."""
    if isinstance(user, str):
        user = db.get_user(user) if db is not None else None
    lang = (user or {}).get("language") or ""
    return lang if lang in LANGS else default_language(db)


def resolve(request, user: dict | None = None) -> str:
    """Sprache einer Anfrage (Reihenfolge siehe Modulbeschreibung)."""
    q = request.query_params.get("lang")
    if q and q[:2].lower() in LANGS:
        return q[:2].lower()
    db = getattr(request.app.state, "db", None)
    header = request.headers.get("accept-language")
    if request.headers.get("authorization", "").lower().startswith("bearer ") and explicit(header):
        return explicit(header)
    if user:
        return user_language(db, user)
    cookie = request.cookies.get(LANG_COOKIE, "")
    if cookie in LANGS:
        return cookie
    return explicit(header) or default_language(db)


def remember(request, user: dict | None) -> str:
    """Sprache für diese Anfrage festhalten (wird von den Anmelde-Abhängigkeiten aufgerufen)."""
    lang = resolve(request, user)
    request.state.lang = lang
    set_current(lang)
    return lang


@contextmanager
def using(lang: str):
    """Texte im Block in dieser Sprache erzeugen (Versand an Empfänger mit eigener Sprache, Hintergrund-Jobs)."""
    token = set_current(lang)
    try:
        yield
    finally:
        _lang.reset(token)


def current() -> str:
    return _lang.get()


def set_current(lang: str):
    return _lang.set(lang if lang in LANGS else DEFAULT)


class Catalog:
    def __init__(self, data: dict):
        self.strings: dict[str, str] = dict(data.get("strings") or {})
        self.html: dict[str, str] = dict(data.get("html") or {})          # Vorlagen der Weboberfläche (webi18n)
        self.patterns: list[tuple[re.Pattern, str, int]] = []
        self.index: dict[str, list[int]] = {}
        self._cache: dict[str, str] = {}
        self.short: set[str] = set()                   # Index-Wörter von Mustern ohne längeres Wort
        for src, dst in sorted((data.get("patterns") or {}).items(), key=lambda kv: -len(kv[0])):
            literal = _PLACEHOLDER.sub("\x00", src)
            words = [w for w in _WORD.findall(literal.replace("\x00", " "))]
            if not words:
                words = _SHORT.findall(literal.replace("\x00", " "))
                if not words:
                    continue
                self.short.update(words)
            parts = re.split(r"(\{\d+\})", src)
            rx = "".join(f"(?P<p{m.group(1)}>.*?)" if (m := _PLACEHOLDER.fullmatch(p)) else re.escape(p.replace(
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

    def whole(self, text: str) -> str | None:
        """Nur ganze Treffer (fester Text oder Muster) – ohne Zerlegen an Trennzeichen."""
        hit = self.strings.get(text)
        return hit if hit is not None else self._pattern(text) if self._wordy(text) else None

    def _wordy(self, text: str) -> bool:
        """Lohnt das Übersetzen? Längere Wörter, Wörter kurzer Muster oder kurze Einträge („Mo, Di“)."""
        return bool(_WORD.search(text)) or any(w in self.short or w in self.strings for w in _SHORT.findall(text))

    def translate(self, text: str) -> str:
        if not text or len(text) < 2:
            return text
        hit = self.strings.get(text)
        if hit is not None:
            return hit
        if not self._wordy(text):
            return text
        core = text.strip()
        if core != text:                                  # Einrückung/Leerzeichen bleiben
            start = text.index(core)
            return text[:start] + self.translate(core) + text[start + len(core):]
        hit = self._cache.get(text)
        if hit is None:
            hit = self._translate(text)
            if len(self._cache) > 20000:                     # gleiche Texte wiederholen sich (Gründe, Meldungen)
                self._cache.clear()
            self._cache[text] = hit
        return hit

    def _translate(self, text: str) -> str:
        best = self._best(text)
        head, sep, tail = text.partition(": ")
        if sep and head in self.strings and tail and (best is None or best[0] <= len(head) + 2):
            # „Außer Haus: …“ – bekannte Bezeichnung, Rest für sich (ein Muster mit mehr festem Text passt genauer)
            return f"{self.strings[head]}: {self.translate(tail)}"
        if sep and head and " " not in head and len(head) <= 64:     # „web02: …“ – der Text ohne Namen passt genauer
            exact = self.strings.get(tail)
            sub = (len(tail), exact) if exact is not None else self._best(tail)
            if sub and (best is None or sub[0] > best[0]):
                return f"{head}: {sub[1]}"
        pieced = self._pieces(text)
        if pieced is not None and (best is None or pieced[0] > best[0]):
            return pieced[1]
        if best is not None:
            return best[1]
        if "\n" in text:                                 # mehrzeilig (Ausgaben, Skripte): Zeile für Zeile
            done = "\n".join(_script_line(line, self) for line in text.split("\n"))
            return done
        for sep in ("; ", " · ", ", "):
            if sep in text:
                parts = text.split(sep)
                done = [self.translate(p) for p in parts]
                if done != parts:
                    return sep.join(done)
        return text

    def _pieces(self, text: str) -> tuple[int, str] | None:
        """Zusammengesetzte Meldungen („Zum Einschalten fehlt: " + Liste, Liste + „ ändern“): bekannter Anfang bzw.
        bekanntes Ende aus dem Katalog übersetzen, den Rest für sich. Gewicht = Länge des bekannten Stücks."""
        def known(piece: str, patterns: bool) -> tuple[int, str] | None:
            hit = self.strings.get(piece)
            if hit is not None:
                return len(piece), hit
            if patterns:
                found = self._best(piece)
                return (found[0], found[1]) if found else None
            return None
        best: tuple[int, str] | None = None
        start: tuple[int, str, int] | None = None
        for i in range(len(text) - 1, 3, -1):                    # bekannter Anfang (endet mit Leerzeichen) …
            if text[i - 1] == " ":
                plain = not text[:i].endswith((": ", "– "))
                hit = known(text[:i], not plain)
                if hit and (start is None or hit[0] > start[0]):  # … mit dem meisten festen Text (nicht „{0} auf {1}“)
                    start = (hit[0], hit[1], i)
                    if plain:                                     # feste Bezeichnung: der längste passt
                        break
        if start:
            best = (start[0], start[1] + self.translate(text[start[2]:]))
        for i in range(1, len(text) - 3):                         # längstes bekanntes Ende
            if text[i] == " " or text[i:i + 2] == ", ":
                hit = known(text[i:], text[i:i + 2] in (", ", " –", " ("))
                if hit and (best is None or hit[0] > best[0]):
                    best = (hit[0], self.translate(text[:i]) + hit[1])
                    break
        return best

    def _pattern(self, text: str) -> str | None:
        best = self._best(text)
        return best[1] if best else None

    def _best(self, text: str) -> tuple[int, str] | None:
        """Bestes Muster für den ganzen Text: (Gewicht = Länge des festen Textes, Übersetzung)."""
        candidates: set[int] = set()
        for w in set(_WORD.findall(text)) | {w for w in _SHORT.findall(text) if w in self.short}:
            candidates.update(self.index.get(w, ()))
        best: tuple[int, str] | None = None
        for n in candidates:
            rx, dst, weight = self.patterns[n]
            m = rx.fullmatch(text)
            if m and (best is None or weight > best[0]):
                values = {k[1:]: self.translate(v) if len(v) < len(text) else v for k, v in m.groupdict().items()}
                try:
                    out = _PLACEHOLDER.sub(lambda g: values.get(g.group(1), g.group(0)), dst)
                except (KeyError, IndexError):
                    continue
                best = (weight, out)
        return best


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


def labels(mapping: dict, lang: str | None = None) -> dict:
    """Bezeichnungs-Liste {Kennung: Text} für die API: die Texte übersetzen, die Kennungen nicht. Nötig, weil die
    Antwort-Übersetzung Werte unter Kennungs-Schlüsseln (z. B. „team“, „mode“, „packages“) bewusst unverändert lässt."""
    return {k: t(v, lang) if isinstance(v, str) else v for k, v in mapping.items()}


def translate(obj, lang: str | None = None):
    """JSON-Daten übersetzen (Werte unter Kennungs-Schlüsseln bleiben unverändert)."""
    cat = catalog(lang or current())
    return _walk(obj, cat) if cat else obj


# --------------------------------------------------------------------------
# Skripte und Konfigurationsdateien zum Herunterladen
# --------------------------------------------------------------------------

_SCRIPT_COMMENT = re.compile(r"^(\s*(?:#+|//|::|REM\b|rem\b|<!--)\s*)(.*?)(\s*(?:-->)?\s*)$")
_SCRIPT_TRAIL = re.compile(r"^(.*?(?:\S\s+|['\"])#\s+)(.+?)(\s*)$")
_XML_TEXT = re.compile(r">([^<>\n]*[A-Za-zÄÖÜäöüß]{3}[^<>\n]*)<")
_SCRIPT_QUOTED = re.compile(r'"((?:[^"\\]|\\.)*)"|\'([^\'\n]*)\'')


def script(text: str, lang: str | None = None) -> str:
    """Erzeugtes Skript (Shell, PowerShell, iPXE, Kickstart …) übersetzen: Kommentare, Texte in Anführungszeichen
    und Kommentare am Zeilenende – nur, was der Katalog kennt; Code, Variablen und Platzhalter bleiben. Signierte
    Dateien (Agents) laufen nie hier durch."""
    cat = catalog(lang or current())
    if not cat or not text:
        return text
    return "\n".join(_script_line(line, cat) for line in text.split("\n"))


def _script_line(line: str, cat: Catalog) -> str:
    if line.startswith("#!") or not line.strip():
        return line
    core = line.strip()
    hit = cat.whole(core)                              # ganze Zeile (Ausgabe des Agents, Text in einer Datei)
    if hit is not None and hit != core:
        start = line.index(core)
        return line[:start] + hit + line[start + len(core):]
    line = _XML_TEXT.sub(lambda x: ">" + (cat.whole(x.group(1)) or x.group(1)) + "<", line)
    m = _SCRIPT_COMMENT.match(line)
    if m and m.group(2):
        hit = cat.translate(m.group(2))
        return m.group(1) + hit + m.group(3) if hit != m.group(2) else line

    def quoted(q: re.Match) -> str:
        double = q.group(1) is not None
        content = q.group(1) if double else q.group(2)
        hit = cat.translate(content)
        quote = '"' if double else "'"
        # nichts, was das Skript anders lesen würde: gleiche Variablen, keine neuen Anführungszeichen
        if hit == content or quote in hit or hit.count("$") != content.count("$") \
                or hit.count("`") != content.count("`"):
            return q.group(0)
        return quote + hit + quote

    line = _SCRIPT_QUOTED.sub(quoted, line)
    m = _SCRIPT_TRAIL.match(line)
    if m and '"' not in m.group(2) and "'" not in m.group(2):
        hit = cat.translate(m.group(2))
        if hit != m.group(2):
            return m.group(1) + hit + m.group(3)
    return line


# --------------------------------------------------------------------------
# API-Beschreibung (OpenAPI)
# --------------------------------------------------------------------------

_BULLET = re.compile(r"^\s*(?:[-*•]|\d+[.)])\s")


def doc_units(text: str) -> list[str]:
    """Docstring in Absätze bzw. Aufzählungspunkte; umbrochene Zeilen werden zusammengefügt ("" = Leerzeile).
    Die Katalog-Schlüssel der API-Beschreibung sind genau diese Einheiten (tools/i18n_check.py)."""
    units, cur = [], []
    for line in text.split("\n"):
        if not line.strip():
            if cur:
                units.append(" ".join(cur))
                cur = []
            units.append("")
            continue
        if _BULLET.match(line) and cur:
            units.append(" ".join(cur))
            cur = []
        cur.append(line.strip())
    if cur:
        units.append(" ".join(cur))
    return units


def translate_openapi(spec: dict, lang: str) -> dict:
    """Kopie der OpenAPI-Beschreibung mit übersetzten summary/description/title (Pfade, Namen bleiben)."""
    cat = catalog(lang)
    if not cat:
        return spec

    def doc(text: str) -> str:
        units = doc_units(text)
        done = [cat.whole(u) or u if u else "" for u in units]
        return "\n".join(done) if done != units else text

    def walk(o):
        if isinstance(o, dict):
            return {k: doc(v) if k in ("summary", "description", "title") and isinstance(v, str) else walk(v)
                    for k, v in o.items()}
        if isinstance(o, list):
            return [walk(v) for v in o]
        return o
    return walk(spec)


# Zustände mit deutschen Kennungen („geplant“, „läuft“ …): der Wert bleibt, daneben kommt `<schlüssel>_label`
LABEL_KEYS = ("status", "state", "kind", "source", "category", "mode", "stage", "name", "severity", "action", "target")


def _walk(obj, cat: Catalog):
    if isinstance(obj, str):
        return cat.translate(obj)
    if isinstance(obj, list):
        return [_walk(v, cat) for v in obj]
    if isinstance(obj, dict):
        out = {}
        for k, v in obj.items():
            if isinstance(k, str) and (k in IDENT_KEYS or k.endswith("_id") or (k == "content" and isinstance(v, str))):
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
    """Anfragen mit Sprache des Benutzers – alles außer den Agent- und Installer-Pfaden (dort gilt die
    Standardsprache des Servers, denn dort fragt kein Benutzer, sondern eine Maschine)."""
    from .roles import INGEST_PATHS, INGEST_PREFIXES
    return not (path in INGEST_PATHS or path.startswith(INGEST_PREFIXES))


def _request_user(request) -> dict | None:
    """Konto der Anfrage, nur für die Sprache (Session-Cookie bzw. persönliches Token) – damit gilt die Sprache des
    Kontos überall, auch in Downloads und Meldungen, die der Endpunkt erzeugt. Anmelden und Rechte prüfen weiter
    die Abhängigkeiten in deps.py."""
    db = getattr(request.app.state, "db", None)
    if db is None or request.url.path.startswith("/static/"):
        return None
    auth = request.headers.get("authorization", "")
    if auth.lower().startswith("bearer "):
        token = auth[7:].strip()
        if not token.startswith("sc_"):
            return None
        import hashlib
        return db.one("SELECT u.language, u.timezone FROM api_tokens t JOIN users u ON u.username = t.username "
                      "WHERE t.token_hash = ?", (hashlib.sha256(token.encode()).hexdigest(),))
    from .deps import current_user
    return current_user(request)


async def middleware(request, call_next):
    """Sprache der Anfrage festlegen; JSON-Antworten der API übersetzen."""
    from starlette.responses import Response
    path = request.url.path
    if not applies(path):
        token = set_current(default_language(getattr(request.app.state, "db", None)))
        try:
            return await call_next(request)
        finally:
            _lang.reset(token)
    account = _request_user(request)
    lang = resolve(request, account)
    token = set_current(lang)
    from . import usertz
    tz_token = usertz.set_current(usertz.resolve(request, account))   # Konto → Browser → Server, gilt im Endpunkt
    try:
        response = await call_next(request)
    finally:
        _lang.reset(token)
        usertz.reset(tz_token)
    if path.startswith("/static/"):
        return response                                     # für alle gleich – der Browser soll sie behalten
    lang = getattr(request.state, "lang", lang)             # nach der Anmeldung: Sprache des Kontos
    response.headers["Content-Language"] = lang
    vary = response.headers.get("vary")
    response.headers["Vary"] = f"{vary}, Accept-Language, Cookie" if vary else "Accept-Language, Cookie"
    if lang == DEFAULT or not path.startswith("/api/") \
            or not (response.headers.get("content-type") or "").startswith("application/json"):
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
