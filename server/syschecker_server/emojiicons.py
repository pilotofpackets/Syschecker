"""Emoji auf den Seiten durch einheitliche Linien-Symbole ersetzen (templates/_icons.html).

Emoji sehen je nach Betriebssystem und Browser anders aus (bunt, schwarz-weiß, Ersatzkästchen). Beim Ausliefern
einer Seite tauscht ``process`` jedes bekannte Emoji im **sichtbaren Text** gegen ein Inline-SVG in Textgröße.
In Attributen (title, data-confirm …), in Skripten, Stilen und Eingabefeldern bleibt der Text unverändert –
so geht nichts kaputt, und auch Symbole aus Meldungen in der Datenbank werden ersetzt.
"""

from __future__ import annotations

import re

from markupsafe import Markup

MAP = {
    "✕": "x", "✖": "x", "❌": "x", "✓": "check", "✔": "check", "✅": "check", "⚙": "settings", "⚠": "alert",
    "🚨": "alert", "⏳": "clock", "🕒": "clock", "🕑": "clock", "🕓": "clock", "⏰": "clock", "🛡": "shield",
    "⛑": "shield", "▶": "play", "⏸": "pause", "🔒": "lock", "🔐": "lock", "🔑": "key", "🐧": "terminal",
    "💾": "hdd", "👤": "user", "👥": "users", "🗄": "database", "🔁": "refresh", "🔄": "refresh", "📦": "package",
    "☁": "cloud", "🖥": "monitor", "💻": "laptop", "📱": "phone", "📋": "clipboard", "🐳": "box", "🧊": "box",
    "📡": "network", "⬆": "arrow-up", "🎉": "star", "⭐": "star", "🌐": "globe", "🗑": "trash", "🔔": "bell",
    "📄": "file", "📁": "folder", "📸": "camera", "🧪": "flask", "🔍": "search", "⌕": "search", "✎": "edit", "🩹": "check",
    "📏": "list", "▤": "list", "💡": "info", "⚡": "zap", "⛔": "ban", "🚫": "ban", "➕": "plus", "♥": "heart",
    "▦": "grid", "🤖": "bot", "✉": "mail", "📨": "mail", "📥": "inbox", "✈": "send", "🦠": "bug", "🧹": "broom",
    "❓": "help", "📖": "book", "🧭": "compass", "📊": "chart",
    "🔴": "dot", "🟠": "dot", "🔵": "dot", "🟢": "dot",
}
COLORS = {"🔴": "var(--crit)", "🟠": "var(--warn)", "🔵": "var(--accent)", "🟢": "var(--ok)", "✓": "", "✕": ""}
_CHARS = re.compile("(" + "|".join(re.escape(k) for k in sorted(MAP, key=len, reverse=True)) + ")️?")
_PARTS = re.compile(r"(<!--.*?-->|<[^>]*>)", re.S)
_RAW = ("script", "style", "textarea", "title", "option")
_PLAIN = ("title", "option")                 # dort passt kein Symbol hinein: Emoji nur entfernen
_STRIP = re.compile(r"(" + "|".join(re.escape(k) for k in sorted(MAP, key=len, reverse=True)) + r")\ufe0f?\s?")
_cache: dict[str, str] = {}


def _svg(env, ch: str) -> str:
    if ch not in _cache:
        icon = env.get_template("_icons.html").module.icon
        svg = str(icon(MAP[ch], "1em"))
        color = COLORS.get(ch)
        if color:
            svg = svg.replace('class="ico"', f'class="ico ico-emoji" style="color:{color}"', 1)
        else:
            svg = svg.replace('class="ico"', 'class="ico ico-emoji"', 1)
        _cache[ch] = svg
    return _cache[ch]


def process(html: str, env) -> str:
    """Emoji im sichtbaren Text ersetzen. ``env``: Jinja-Umgebung mit templates/_icons.html."""
    if not _CHARS.search(html):
        return html
    out, raw = [], None
    for part in _PARTS.split(html):
        if part.startswith("<"):
            tag = re.match(r"<\s*(/?)\s*([a-zA-Z0-9]+)", part)
            if tag:
                closing, name = tag.group(1) == "/", tag.group(2).lower()
                if raw and closing and name == raw:
                    raw = None
                elif not raw and not closing and name in _RAW and not part.endswith("/>"):
                    raw = name
            # Attribute (title, data-confirm …): Emoji entfernen, Text bleibt – außer in Skripten/Stilen
            out.append(part if raw in ("script", "style", "textarea") else _STRIP.sub("", part))
        elif raw in _PLAIN:
            out.append(_STRIP.sub("", part))
        elif raw or not part:
            out.append(part)
        else:
            out.append(_CHARS.sub(lambda m: _svg(env, m.group(1)), part))
    return "".join(out)


def markup(text: str, env) -> Markup:
    return Markup(process(str(text), env))
