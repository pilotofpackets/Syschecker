"""Abmachungen für die Oberfläche, die in jeder Vorlage gelten."""

import re
from html.parser import HTMLParser
from pathlib import Path

import pytest

TPL = Path(__file__).resolve().parent.parent / "server" / "syschecker_server" / "templates"
FILES = sorted(TPL.glob("*.html"))
# Mehrzeilig bleibt nur, was wirklich ein Text ist: Schlüssel/Zertifikate, Notizen, Nachrichten, fremde Konfiguration
FREE_TEXT = re.compile(r'name="[^"]*(key|pem|cert|note|message|reason|text|comment|config|rclone|description|body|cmd|script|_ca)[^"]*"|data-access-json')


@pytest.mark.parametrize("path", FILES, ids=lambda p: p.name)
def test_buttons_and_menu_items_have_no_trailing_dots(path):
    src = path.read_text(encoding="utf-8")
    for tag, body in re.findall(r"<(button|a)\b[^>]*>([^<]*)</\1>", src):
        assert not body.strip().endswith("…") or "{{" in body, f"{tag}: {body.strip()}"
        assert not body.strip().startswith("?") or body.strip() == "?", body


@pytest.mark.parametrize("path", FILES, ids=lambda p: p.name)
def test_lists_use_one_field_per_entry(path):
    src = path.read_text(encoding="utf-8")
    assert "pro Zeile" not in re.sub(r"\{#.*?#\}", "", src, flags=re.S)
    for tag in re.findall(r"<textarea\b[^>]*>", src):
        assert "data-list" in tag or FREE_TEXT.search(tag), tag


def test_job_link_is_a_button():
    macro = (TPL / "_macros.html").read_text(encoding="utf-8").split("macro joblink", 1)[1].split("endmacro", 1)[0]
    assert 'class="btn' in macro and "/jobs/" in macro


# Titel in Listen dürfen verlinkt sein (die ganze Zeile ist das Ziel), sonst sind Wege zu Jobs und Aktionen Knöpfe
TITLES = re.compile(r'class="rl-title"[^>]*>\s*$')
ACTION = re.compile(r"\b(eintragen|anlegen|hinterlegen|einrichten|einschalten|hinzufügen|bearbeiten|ändern|starten|erstellen|"
                    r"abrufen|festlegen|verbinden|einstellen|leeren)$", re.I)


@pytest.mark.parametrize("path", FILES, ids=lambda p: p.name)
def test_actions_and_job_links_are_buttons(path):
    src = re.sub(r"\{#.*?#\}", "", path.read_text(encoding="utf-8"), flags=re.S)
    for m in re.finditer(r"<a\b((?:[^>{]|\{\{.*?\}\}|\{%.*?%\})*)>(.*?)</a>", src, re.S):
        attrs, text = m[1], re.sub(r"<[^>]+>|\{%.*?%\}", "", m[2]).strip()
        if "class=" in attrs or TITLES.search(src[max(0, m.start() - 80):m.start()]):
            continue
        assert not re.search(r'href="/(jobs|tasks)/\{\{', attrs), f"Job-Link als Text: {m[0][:120]}"
        assert not ACTION.search(text) or ">" in text, f"Aktion als Textlink: {m[0][:160]}"


# Keine Textlinks: Was man anklickt, sieht nach Knopf (btn, act), Verweis-Knopf im Satz (ref) oder Karte/Reiter aus.
# Ausgenommen sind Navigationen, Zeilentitel, reine Datennamen ({{ host.hostname }}) und Spaltenköpfe zum Sortieren.
BUTTON_LIKE = re.compile(r"\b(btn|ref|act|menu-item|badge|hchip|host-chip|tile|stat-row|bar-row|summary-card|help-card|vt-card|"
                         r"pick-card|choice|action-btn|service-card|kpi|rl-row|skip-link|brand)\b")
NAVS = {"tabs", "tabs-more", "secnav", "seg", "settings-nav", "wz-nav", "help-links", "dropdown-menu", "menu-items", "kv-strip"}
VOID = {"input", "br", "img", "meta", "link", "hr", "col", "source", "wbr", "path", "circle", "rect", "line"}


class _Links(HTMLParser):
    def __init__(self):
        super().__init__()
        self.stack, self.cur, self.bad = [], None, []

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        cls = a.get("class") or ""
        if tag == "a":
            free = any(t in ("nav", "header", "footer") or NAVS & set(c.split()) or "rl-title" in c for t, c in self.stack)
            self.cur = [self.getpos()[0], a.get("href") or "", "", bool(free or BUTTON_LIKE.search(cls))]
        elif self.cur and BUTTON_LIKE.search(cls):
            self.cur[3] = True
        if tag not in VOID:
            self.stack.append((tag, cls))

    def handle_endtag(self, tag):
        for i in range(len(self.stack) - 1, -1, -1):
            if self.stack[i][0] == tag:
                del self.stack[i:]
                break
        if tag == "a" and self.cur:
            line, href, text, ok = self.cur
            if not ok and "sort=" not in href and re.search(r"[^\W\d_]{2,}", text):
                self.bad.append(f"Zeile {line}: {text.strip()} ({href})")
            self.cur = None

    def handle_data(self, data):
        if self.cur:
            self.cur[2] += data


def text_links(src: str) -> list[str]:
    def blank(repl=""):
        return lambda m: repl + "\n" * m[0].count("\n")
    for rx, repl in ((r"\{#.*?#\}", ""), (r"<script\b.*?</script>", ""), (r"\{\{.*?\}\}", "§"), (r"\{%.*?%\}", "")):
        src = re.sub(rx, blank(repl), src, flags=re.S)
    p = _Links()
    p.feed(src)
    return p.bad


def test_text_link_check_finds_and_spares_the_right_ones():
    assert text_links('<p>siehe <a href="/help/handbuch/git">Anleitung</a></p>')
    assert text_links('<p><a class="muted" href="/x">alle ansehen</a></p>')
    assert not text_links('<a class="ref" href="/teams">Teams</a><nav><a href="/">Start</a></nav><a href="/h">{{ h.name }}</a>')


@pytest.mark.parametrize("path", FILES, ids=lambda p: p.name)
def test_no_plain_text_links(path):
    src = path.read_text(encoding="utf-8")
    assert not text_links(src), "\n".join(text_links(src))
    for script in re.findall(r"<script\b.*?</script>", src, re.S):
        for tag in re.findall(r"<a\b[^>]*>", script):
            assert BUTTON_LIKE.search(tag), tag


# Fenster (Seitenpanels): Abbrechen und Speichern stehen in einer Fußzeile am unteren Rand, Abbrechen immer links davon.
WINDOW = re.compile(r"\{% call m\.open_panel\(.*?\{% endcall %\}|<dialog\b.*?</dialog>", re.S)


@pytest.mark.parametrize("path", FILES, ids=lambda p: p.name)
def test_windows_keep_their_buttons_at_the_bottom(path):
    for w in WINDOW.findall(path.read_text(encoding="utf-8")):
        if "caller()" in w:                                     # Bausteine in _macros.html bringen die Fußzeile mit
            continue
        feet = re.findall(r'<div class="(?:form-actions|drawer-foot)".*?</div>', w, re.S)
        rest = re.sub(r'<div class="(?:form-actions|drawer-foot)".*?</div>|<form method="get".*?</form>', "", w, flags=re.S)
        assert 'type="submit"' not in rest, f"Knopf zum Absenden außerhalb der Fußzeile: {w[:90]}"
        for foot in feet:
            last = re.findall(r"<button\b[^>]*>", foot)
            assert "data-close" not in last[-1] or len(last) == 1, f"Abbrechen gehört links neben Speichern: {w[:90]}"


def test_spacing_classes_exist():
    """„mt-16“ stand in einer Seite, aber nicht im Stylesheet: Der Abstand fehlte, ohne dass es auffiel."""
    css = (TPL.parent / "static" / "style.css").read_text()
    pattern = r"(?<![\w-])(?:[mp][tblrxy]?-\d+|fs-\w+|gap-\d+)(?![\w-])"
    known = set(re.findall(r"\.(" + pattern.replace(r"(?<![\w-])", "") + ")", css))
    used = {(f.name, c) for f in FILES for attr in re.findall(r'class="([^"]*)"', f.read_text())
            for c in re.findall(pattern, attr)}
    assert used and not sorted(u for u in used if u[1] not in known)


def test_live_pages_really_refresh_themselves():
    """data-live schaltet die automatische Aktualisierung ab – dann muss die Seite selbst nachladen."""
    live = [f for f in FILES if re.search(r"<[a-z]+ [^>]*\bdata-live\b", f.read_text())]
    assert live and not [f.name for f in live if "fetch(" not in f.read_text() or "setInterval(" not in f.read_text()]
