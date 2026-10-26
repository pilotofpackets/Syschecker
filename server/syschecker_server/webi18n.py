"""Weboberfläche auf Englisch: Vorlagen beim Kompilieren übersetzen, Ausgaben beim Rendern.

Die Vorlagen bleiben deutsch geschrieben. Für Englisch gibt es eine zweite Jinja-Umgebung mit eigenem Cache:

1. **Statischer Text** – `HtmlTranslator` bekommt den Token-Strom des Jinja-Lexers. Zwischen zwei Anweisungen
   (`{% … %}`) setzt er Text und Ausdrücke (`{{ … }}`) zu einem Abschnitt zusammen (Ausdrücke als Platzhalter) und
   übersetzt darin
   - Textläufe: Text samt Inline-Auszeichnung (`<a>`, `<b>`, `<code>` …) und Platzhaltern bis zum nächsten
     Block-Element – „Host <b>{0}</b> entfernen“ wird als Ganzes übersetzt, die Ausdrücke dürfen die Reihenfolge
     wechseln,
   - Attribute, die Text zeigen (`title`, `placeholder`, `aria-label`, `alt`, `data-confirm`, Beschriftung von
     Knöpfen),
   - Zeichenketten in Skripten und `on…`-Attributen (`confirm('…')`).
   Ausdrücke in anderen Attributen (`href`, `value` …), in Skripten und in `<textarea>` bekommen den Filter
   `_keep`: Kennungen und Formularwerte bleiben, wie sie sind.
2. **Ausgaben** – `finalize` übersetzt jede Zeichenkette, die ein Ausdruck ausgibt (Bezeichnungen und Meldungen aus
   Python, Texte aus `{% set … %}` und Makro-Argumenten), über `locale/en.json` (feste Texte und Vorlagen).
3. Datums- und Zeitfilter liefern englische Formate (`webi18n.FILTERS`).

Dieselbe Klasse sammelt im Modus `collect` alle Texte (`tools/i18n_check.py`) – was übersetzt wird und was im Katalog
steht, kommt so aus derselben Zerlegung. Die englischen Fassungen stehen in `locale/en.json` unter `html`.
"""

from __future__ import annotations

import re

from jinja2 import pass_eval_context
from jinja2.ext import Extension
from jinja2.filters import do_tojson
from jinja2.lexer import Token
from markupsafe import Markup, escape

from . import i18n

MARK = "\x00"
_MARKER = re.compile("\x00(\\d+)\x00")
_PH = re.compile(r"\{(\d+)\}")
_TAGPH = re.compile(r"\[\[(\d+)\]\]")
_TAG = re.compile(r"<[^<>]*>")
INLINE = frozenset({"a", "abbr", "b", "br", "cite", "code", "dfn", "em", "i", "kbd", "mark", "q", "s", "samp",
                    "small", "span", "strong", "sub", "sup", "time", "u", "var", "wbr"})
TEXT_ATTRS = frozenset({"title", "placeholder", "aria-label", "alt", "label", "data-confirm", "data-title",
                        "data-label", "data-empty", "data-hint", "data-tip"})
BUTTON_INPUTS = frozenset({"submit", "button", "reset"})
_ATTR = re.compile(r"""([^\s=/>"']+)(?:(\s*=\s*)("[^"]*"|'[^']*'|[^\s>]+))?""")
_OPEN_ATTR = re.compile(r"""([^\s=/>"']+)\s*=\s*["'][^"']*$""")
_JS_STR = re.compile(r"""'((?:[^'\\\n]|\\.)*)'|"((?:[^"\\\n]|\\.)*)"|`((?:[^`\\]|\\.)*)`""")
_LETTERS = re.compile(r"[A-Za-zÄÖÜäöüß]{2,}")
_TAGNAME = re.compile(r"<(/?)([A-Za-z][\w:-]*)")
_WS = re.compile(r"\s+")
_WRAP = re.compile(r"^(<([a-z]+)\b[^>]*>)(.*)(</\2\s*>)$", re.S | re.I)
# Text für Menschen (in Skripten): Umlaut, Leerzeichen zwischen Wörtern oder großgeschriebenes Wort
_WORD_LC = re.compile(r"^[a-zäöüß]{4,}(?: \S{1,3})?$")
_JS_SHOWN = re.compile(r"(?:[?:]|\b(?:textContent|innerText|title)\s*=)\s*$")
_HUMAN = re.compile(r"[äöüÄÖÜß„“…–]|[A-Za-z]{2,}[ ,.:?!]+[A-Za-z]{2,}|^[A-ZÄÖÜ][a-zäöüß]{2,}")


def has_text(key: str) -> bool:
    """Lohnt sich die Übersetzung? (Buchstaben außerhalb von Platzhaltern und Tags)"""
    text = _TAGPH.sub(" ", _PH.sub(" ", key.replace("&nbsp;", " ")))
    return bool(_LETTERS.search(re.sub(r"<[^>]*>", " ", text)))


class HtmlTranslator:
    """Zerlegt Abschnitte einer Vorlage in übersetzbare Einheiten und ersetzt sie (oder sammelt sie)."""

    def __init__(self, table: dict[str, str] | None, collect: set[str] | None = None):
        self.table = table or {}
        self.collect = collect
        self.mode = "text"            # text | tag | script | style | textarea | pre | comment
        self.tag_quote = ""           # offenes Anführungszeichen in einem Tag über Abschnittsgrenzen

    # ---- Schlüssel ---------------------------------------------------------------------------------------

    def _lookup(self, raw: str, whitespace: bool = True) -> tuple[str | None, list[str]]:
        """raw mit Markern → (übersetzter Text mit Markern | None, Marker in Reihenfolge).

        Im Schlüssel stehen Ausdrücke als {0}, {1} … und Tags als [[0]], [[1]] … – die Übersetzung setzt beide
        an passender Stelle ein, die Tags samt Attributen kommen unverändert aus der Vorlage zurück."""
        tags: list[str] = []

        def tag(m: re.Match) -> str:
            tags.append(m.group(0))
            return "[[%d]]" % (len(tags) - 1)

        key = _TAG.sub(tag, raw)
        markers = _MARKER.findall(key)
        for n, m in enumerate(markers):
            key = key.replace(f"{MARK}{m}{MARK}", "{%d}" % n, 1)
        if whitespace:
            key = _WS.sub(" ", key).strip()
        if not key or not has_text(key):
            return None, markers
        if self.collect is not None:
            self.collect.add(key)
            return None, markers
        hit = self.table.get(key)
        if hit is None:
            return None, markers
        if sorted(map(int, _PH.findall(hit))) != list(range(len(markers))) \
                or sorted(map(int, _TAGPH.findall(hit))) != list(range(len(tags))):
            return None, markers                                  # Platzhalter passen nicht – lieber deutsch
        hit = _PH.sub(lambda g: f"{MARK}{markers[int(g.group(1))]}{MARK}", hit)
        return _TAGPH.sub(lambda g: tags[int(g.group(1))], hit), markers

    def _translate_run(self, raw: str) -> str:
        core = raw.strip()
        if not core:
            return raw
        lead = raw[:len(raw) - len(raw.lstrip())]
        trail = raw[len(raw.rstrip()):]
        # Inline-Tags, die den ganzen Lauf umschließen (<a class="btn" …>Abbrechen</a>), gehören nicht zum Schlüssel
        before, after = "", ""
        while True:
            m = _WRAP.match(core)
            if not m or f"</{m.group(2)}" in m.group(3).lower() or f"<{m.group(2)}" in m.group(3).lower():
                break
            before, after, core = before + m.group(1), m.group(4) + after, m.group(3)
        inner = core.strip()
        if not inner:
            return raw
        pad_l = core[:len(core) - len(core.lstrip())]
        pad_r = core[len(core.rstrip()):]
        hit, _ = self._lookup(inner)
        return lead + before + pad_l + hit + pad_r + after + trail if hit is not None else raw

    def _translate_js(self, code: str, attr_quote: str = "") -> str:
        def one(m: re.Match) -> str:
            quote = m.group(0)[0]
            content = next(g for g in m.groups() if g is not None)
            plain = _MARKER.sub(" ", content)
            # Kennungen wie 'click', 'hidden', 'GET' bleiben; einzelne kleingeschriebene Wörter nur, wo sie angezeigt
            # werden (Wert nach „?“/„:“ bzw. Zuweisung an textContent) – nicht in Vergleichen wie ["fertig"].indexOf(…)
            if not _HUMAN.search(plain) and not (_WORD_LC.match(plain) and _JS_SHOWN.search(code, 0, m.start())):
                return m.group(0)
            hit, _ = self._lookup(content, whitespace=False)
            if hit is None:
                return m.group(0)
            hit = hit.replace("\\", "\\\\").replace(quote, "\\" + quote) if quote != "`" else hit.replace("`", "\\`")
            if attr_quote == '"':
                hit = hit.replace('"', "&quot;")
            elif attr_quote == "'":
                hit = hit.replace("'", "&#39;")
            return quote + hit + quote
        return _JS_STR.sub(one, code)

    # ---- Tags --------------------------------------------------------------------------------------------

    def _translate_tag(self, tag: str, keep: set[str]) -> str:
        """Vollständiger Tag: Textattribute übersetzen, Marker in übrigen Attributen festhalten."""
        m = _TAGNAME.match(tag)
        name = m.group(2).lower() if m else ""
        attrs = {a.group(1).lower(): (a.group(3) or "") for a in _ATTR.finditer(tag[m.end():] if m else "")}
        input_type = attrs.get("type", "").strip("\"'").lower()
        out, pos = [], (m.end() if m else 0)
        out.append(tag[:pos])
        for a in _ATTR.finditer(tag, pos):
            out.append(tag[pos:a.start()])
            pos = a.end()
            aname, eq, value = a.group(1).lower(), a.group(2), a.group(3)
            if value is None:
                keep.update(_MARKER.findall(a.group(0)))
                out.append(a.group(0))
                continue
            quote = value[0] if value[:1] in ("'", '"') else ""
            inner = value[1:-1] if quote else value
            textual = aname in TEXT_ATTRS or (aname == "value" and name in ("input",) and input_type in BUTTON_INPUTS)
            if textual:
                hit, _ = self._lookup(inner)
                new_inner = hit if hit is not None else inner
                if hit is not None and quote:
                    new_inner = new_inner.replace(quote, "&quot;" if quote == '"' else "&#39;")
            elif aname.startswith("on"):
                keep.update(_MARKER.findall(inner))
                new_inner = self._translate_js(inner, quote)
            else:
                keep.update(_MARKER.findall(inner))
                new_inner = inner
            out.append(f"{a.group(1)}{eq}{quote}{new_inner}{quote}")
        out.append(tag[pos:])
        return "".join(out)

    def _partial_tag(self, part: str, keep: set[str], start_quote: str = "") -> str:
        """Stück eines Tags, der über Abschnittsgrenzen geht ({% if %} im Tag): vollständige Attribute wie sonst,
        ein angebrochener Attributwert am Anfang oder Ende bleibt unverändert."""
        head = tail = ""
        if start_quote:
            q = part.find(start_quote)
            cut = len(part) if q < 0 else q + 1
            head, part = part[:cut], part[cut:]
            if self.open_attr not in TEXT_ATTRS:          # Ausdrücke in title & Co. übersetzt finalize_en
                keep.update(_MARKER.findall(head))
        if self._tag_end(part, 0)[1]:
            m = _OPEN_ATTR.search(part)
            cut = m.start() if m else 0
            part, tail = part[:cut], part[cut:]
            self.open_attr = m.group(1).lower() if m else ""
            if self.open_attr not in TEXT_ATTRS:
                keep.update(_MARKER.findall(tail))
        return head + (self._translate_tag(part, keep) if part else "") + tail

    open_attr = ""                                        # Attribut, dessen Wert über die Abschnittsgrenze geht

    @staticmethod
    def _tag_end(s: str, i: int, quote: str = "") -> tuple[int, str]:
        """Ende des Tags ab i (Index nach '>') bzw. -1, dazu das offene Anführungszeichen."""
        while i < len(s):
            c = s[i]
            if quote:
                if c == quote:
                    quote = ""
            elif c in ("'", '"'):
                quote = c
            elif c == ">":
                return i + 1, ""
            i += 1
        return -1, quote

    # ---- Abschnitt ---------------------------------------------------------------------------------------

    def process(self, s: str) -> tuple[str, set[str]]:
        """Abschnitt (Text mit Markern) übersetzen → (neuer Text, Marker, die `_keep` bekommen)."""
        keep: set[str] = set()
        out: list[str] = []
        run: list[str] = []
        i = 0

        def flush():
            if run:
                out.append(self._translate_run("".join(run)))
                run.clear()

        while i < len(s):
            if self.mode == "comment":
                j = s.find("-->", i)
                if j < 0:
                    out.append(s[i:])
                    keep.update(_MARKER.findall(s[i:]))
                    return "".join(out), keep
                out.append(s[i:j + 3])
                keep.update(_MARKER.findall(s[i:j + 3]))
                i, self.mode = j + 3, "text"
                continue
            if self.mode == "tag":                                # Tag aus dem vorigen Abschnitt geht weiter
                start_quote = self.tag_quote
                end, self.tag_quote = self._tag_end(s, i, self.tag_quote)
                part = s[i:] if end < 0 else s[i:end]
                out.append(self._partial_tag(part, keep, start_quote))
                if end < 0:
                    return "".join(out), keep
                i, self.mode = end, self._after_tag_mode
                continue
            if self.mode in ("script", "style", "textarea"):
                close = re.compile(r"</\s*%s\s*>" % self.mode, re.I).search(s, i)
                body = s[i:] if not close else s[i:close.start()]
                keep.update(_MARKER.findall(body))
                out.append(self._translate_js(body) if self.mode == "script" else body)
                if not close:
                    return "".join(out), keep
                out.append(close.group(0))
                i, self.mode = close.end(), "text"
                continue
            # Text bzw. <pre>
            if s.startswith("<!--", i):
                flush()
                self.mode = "comment"
                continue
            if s.startswith("<!", i):                          # <!DOCTYPE …>
                flush()
                end = s.find(">", i)
                end = len(s) if end < 0 else end + 1
                out.append(s[i:end])
                i = end
                continue
            if s[i] == "<" and _TAGNAME.match(s, i):
                m = _TAGNAME.match(s, i)
                closing, name = m.group(1) == "/", m.group(2).lower()
                end, quote = self._tag_end(s, m.end())
                next_mode = self.mode
                if not closing and name in ("script", "style", "textarea"):
                    next_mode = name
                elif not closing and name == "pre":
                    next_mode = "pre"
                elif closing and name == "pre":
                    next_mode = "text"
                inline = name in INLINE and self.mode != "pre"
                if end < 0:                                       # Tag endet erst im nächsten Abschnitt
                    flush()
                    out.append(self._partial_tag(s[i:], keep))
                    self.mode, self.tag_quote, self._after_tag_mode = "tag", quote, next_mode
                    return "".join(out), keep
                tag = s[i:end]
                if inline:                                        # Teil des Textlaufs; title & Co. trotzdem übersetzen
                    run.append(self._translate_tag(tag, keep))
                else:
                    flush()
                    out.append(self._translate_tag(tag, keep))
                self.mode = next_mode
                i = end
                continue
            if self.mode == "pre" and s[i] == "\n":
                flush()
                out.append("\n")
                i += 1
                continue
            j = i + 1
            while j < len(s) and s[j] != "<" and not (self.mode == "pre" and s[j] == "\n"):
                j += 1
            run.append(s[i:j])
            i = j
        flush()
        return "".join(out), keep

    _after_tag_mode = "text"


# --------------------------------------------------------------------------
# Jinja-Erweiterung
# --------------------------------------------------------------------------

class TranslateExtension(Extension):
    """Übersetzt den statischen Text jeder Vorlage beim Kompilieren (Umgebung mit `environment.i18n_table`)."""

    def filter_stream(self, stream):
        env = self.environment
        tr = HtmlTranslator(getattr(env, "i18n_table", None), getattr(env, "i18n_collect", None))
        buf: list[tuple] = []

        def flush():
            if not buf:
                return
            vars_: list[list[Token]] = []
            parts = []
            for kind, value in buf:
                if kind == "data":
                    parts.append(value[1])
                else:
                    parts.append(f"{MARK}{len(vars_)}{MARK}")
                    vars_.append(value)
            text, keep = tr.process("".join(parts))
            lineno = buf[0][1][0] if buf[0][0] == "data" else buf[0][1][0].lineno
            buf.clear()
            pos = 0
            for m in _MARKER.finditer(text):
                if m.start() > pos:
                    yield Token(lineno, "data", text[pos:m.start()])
                toks = vars_[int(m.group(1))]
                if m.group(1) in keep:
                    ln = toks[0].lineno
                    yield toks[0]
                    yield Token(ln, "lparen", "(")
                    yield from toks[1:-1]
                    yield Token(ln, "rparen", ")")
                    yield Token(ln, "pipe", "|")
                    yield Token(ln, "name", "_keep")
                    yield toks[-1]
                else:
                    yield from toks
                pos = m.end()
            if pos < len(text):
                yield Token(lineno, "data", text[pos:])

        tokens = iter(stream)
        for tok in tokens:
            if tok.type == "data":
                buf.append(("data", (tok.lineno, tok.value)))
            elif tok.type == "variable_begin":
                var = [tok]
                for t in tokens:
                    var.append(t)
                    if t.type == "variable_end":
                        break
                buf.append(("var", var))
            else:
                yield from flush()
                yield tok
        yield from flush()


# --------------------------------------------------------------------------
# Laufzeit: Ausgaben, Filter
# --------------------------------------------------------------------------

def keep(value):
    """Wert unverändert ausgeben (Kennungen, Formularwerte): nicht übersetzen, nur maskieren."""
    if value is None or isinstance(value, Markup):
        return value
    if isinstance(value, (bool, int, float)):
        return value
    return Markup(escape(value))


def finalize_en(value):
    if type(value) is str:                       # Markup (schon fertiges HTML) bleibt
        return i18n.t(value, "en")
    return value


def _safe_en(value):
    if type(value) is str:
        value = i18n.t(value, "en")
    return Markup(value)


def _escape_en(value):
    if type(value) is str:
        value = i18n.t(value, "en")
    return escape(value)


def english_environment(base):
    """Zweite Umgebung neben `base` (gleicher Lader und Globals, eigener Cache) für englische Seiten."""
    from jinja2 import Environment
    env = Environment(loader=base.loader, autoescape=base.autoescape, extensions=[TranslateExtension],
                      finalize=finalize_en, auto_reload=base.auto_reload, undefined=base.undefined,
                      trim_blocks=base.trim_blocks, lstrip_blocks=base.lstrip_blocks)
    env.globals = base.globals                    # gemeinsam: später ergänzte Globals gelten für beide
    cat = i18n.catalog("en")
    env.i18n_table = cat.html if cat else {}
    sync_filters(base, env)
    return env


@pass_eval_context
def _tojson_en(eval_ctx, value, indent=None):
    """Daten für Skripte (Diagramme, Listen): Texte übersetzen, Kennungen bleiben (wie bei der API)."""
    return do_tojson(eval_ctx, i18n.translate(value, "en"), indent)


OVERRIDES = {"safe": _safe_en, "e": _escape_en, "escape": _escape_en, "tojson": _tojson_en}


def sync_filters(base, env) -> None:
    """Filter der deutschen Umgebung übernehmen (Module ergänzen sie beim Import) – plus englische Fassungen."""
    for name, fn in base.filters.items():
        if name not in OVERRIDES and env.filters.get(name) is not fn:
            env.filters[name] = EN_FILTERS.get(name, fn)
    env.filters.update(OVERRIDES)
    env.filters["_keep"] = keep
    base.filters.setdefault("_keep", keep)


EN_FILTERS: dict = {}           # englische Fassungen deutscher Filter (web.py trägt ago, dt, duration … ein)
