#!/usr/bin/env python3
"""Englischen Katalog prüfen: findet deutsche Texte in Server-Code und Vorlagen ohne Übersetzung in locale/en.json.

    python tools/i18n_check.py            # fehlende und verwaiste Einträge auflisten (Exit 1 bei fehlenden)
    python tools/i18n_check.py --json     # fehlende als JSON-Gerüst ausgeben ({"strings": {...}, "patterns": {...}})

Erfasst werden Zeichenketten und f-Strings mit deutschem Text (Umlaute, typische Wörter). Ausgenommen sind
Docstrings, SQL, Log-Aufrufe, mehrzeilige Texte (Skripte, Vorlagen) und Module, deren Texte nie über die API gehen.
f-Strings werden zu Mustern: f"Host {name} fehlt" → "Host {0} fehlt".
"""

from __future__ import annotations

import ast
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1] / "server" / "syschecker_server"
CATALOG = ROOT / "locale" / "en.json"
SKIP_FILES = {"metrics.py", "baseinstall.py", "i18n.py", "webi18n.py", "helpcontent.py", "manuals.py"}
GER = re.compile(r"[äöüÄÖÜß„“–]|\b(der|die|das|und|oder|nicht|kein|keine|ist|sind|wird|werden|für|mit|von|bei|nach|noch|"
                 r"nur|schon|bitte|fehlt|ungültig|gesperrt|erforderlich|gefunden|Benutzer|Rolle|Passwort|Host|Hosts|"
                 r"Datei|Job|Fehler)\b")
SQLISH = re.compile(r"\b(SELECT|INSERT|UPDATE|DELETE FROM|CREATE TABLE|WHERE|JOIN)\b")
SKIP_CALLS = {"query", "one", "execute", "executemany", "debug", "info", "warning", "exception", "error"}


def _template(node: ast.JoinedStr) -> str:
    parts, n = [], 0
    for v in node.values:
        if isinstance(v, ast.Constant) and isinstance(v.value, str):
            parts.append(v.value.replace("{", "{{").replace("}", "}}"))
        else:
            parts.append("{%d}" % n)
            n += 1
    return "".join(parts)


def _vocabulary() -> set[str]:
    """Deutsche Wörter, die der Katalog schon kennt (kommen im Deutschen vor, in keiner englischen Fassung) –
    findet auch Texte ohne Umlaute und ohne die Wörter aus GER („7 Tage“, „Deploy-Key anlegen“)."""
    if not CATALOG.exists():
        return set()
    cat = json.loads(CATALOG.read_text(encoding="utf-8"))
    words = lambda s: set(re.findall(r"[A-Za-zÄÖÜäöüß]{3,}", re.sub(
        r"\{\d+\}|\[\[\d+\]\]|&\w+;|https?://\S+|[\w./-]+\.(?:md|py|sh|ps1|json|html|txt)\b", " ", s)))
    de, en = set(), set()
    for section in ("strings", "patterns", "html"):
        for k, v in (cat.get(section) or {}).items():
            de |= words(k)
            en |= {w.lower() for w in words(v)}
    return {w for w in de if w.lower() not in en}


VOCAB = _vocabulary()


def _german(text: str) -> bool:
    return bool(GER.search(text)) or any(w in VOCAB for w in re.findall(r"[A-Za-zÄÖÜäöüß]{3,}", text))


def _wanted(text: str) -> bool:
    if "\n" in text or len(text) > 400 or len(text) < 2 or SQLISH.search(text):
        return False
    if re.fullmatch(r"[\w.-]+", text) and not re.search(r"[A-ZÄÖÜäöüß]", text) and text not in VOCAB:
        return False
    return True


def extract(root: Path = ROOT, files: list[Path] | None = None) -> tuple[set[str], set[str]]:
    consts, patterns = set(), set()
    for path in files or sorted(root.glob("*.py")):
        if path.name in SKIP_FILES:
            continue
        tree = ast.parse(path.read_text(encoding="utf-8"))
        skip: set[int] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Expr) and isinstance(node.value, ast.Constant):
                skip.add(id(node.value))                                   # Docstrings
            if isinstance(node, ast.Call) and getattr(node.func, "attr", "") in SKIP_CALLS:
                for arg in node.args:
                    skip.update(id(sub) for sub in ast.walk(arg))          # SQL und Server-Logs
            if isinstance(node, ast.JoinedStr):
                skip.update(id(v) for v in node.values)
        for node in ast.walk(tree):
            if id(node) in skip:
                continue
            if isinstance(node, ast.JoinedStr):
                text = _template(node)
                literal = re.sub(r"\{\d+\}", "", text)
                if _german(literal) and re.search(r"[A-Za-zäöü]{3}", literal) and _wanted(text):
                    patterns.add(text)
            elif isinstance(node, ast.Constant) and isinstance(node.value, str):
                text = node.value
                if _wanted(text) and (_german(text) or (
                        re.fullmatch(r"[A-ZÄÖÜ][a-zäöüß]+(?:[ -/][A-Za-zäöüß]+)*", text) and len(text) > 3)):
                    consts.add(text)
    return consts, patterns - consts


def extract_templates(root: Path = ROOT) -> tuple[set[str], set[str], set[str]]:
    """Vorlagen: statischer Text (Schlüssel wie webi18n sie bildet) und deutsche Zeichenketten in Ausdrücken."""
    sys.path.insert(0, str(root.parent))
    from jinja2 import Environment, FileSystemLoader, nodes
    from syschecker_server import webi18n
    env = Environment(loader=FileSystemLoader(str(root / "templates")), autoescape=True,
                      extensions=[webi18n.TranslateExtension])
    env.i18n_collect, env.i18n_table = set(), {}
    consts, patterns = set(), set()
    for name in sorted(env.list_templates()):
        source = env.loader.get_source(env, name)[0]
        tree = env.parse(source)
        concat_parts = set()
        for node in tree.find_all(nodes.Concat):
            parts, n = [], 0
            for sub in node.nodes:
                concat_parts.add(id(sub))
                if isinstance(sub, nodes.Const) and isinstance(sub.value, str):
                    parts.append(sub.value.replace("{", "{{").replace("}", "}}"))
                else:
                    parts.append("{%d}" % n)
                    n += 1
            text = "".join(parts)
            if _german(re.sub(r"\{\d+\}", "", text)) and _wanted(text):
                patterns.add(text)
        for node in tree.find_all(nodes.Const):
            if id(node) in concat_parts or not isinstance(node.value, str):
                continue
            text = node.value
            if _wanted(text) and (_german(text) or (
                    re.fullmatch(r"[A-ZÄÖÜ][a-zäöüß]+(?:[ -/][A-Za-zäöüß]+)*", text) and len(text) > 3)):
                consts.add(text)
    return set(env.i18n_collect), consts, patterns - consts


# ---- Skripte (mehrzeilige Vorlagen im Server) und Agents --------------------------------------------------

_COMMENT = re.compile(r"^\s*(?:#+|//|::|REM\b|rem\b|<!--)\s*(.*?)\s*(?:-->)?\s*$")
_TRAIL = re.compile(r"(?:\S\s+|['\"])#\s+([^\"']+?)\s*$")
_QUOTED = re.compile(r'"((?:[^"\\]|\\.)*)"|\'([^\'\n]*)\'')
_CODEISH = re.compile(r"[=|\\]|&&|\$\w|\b[a-z_]\w*\(|\{\s*$|^\s*[\w.-]+\s*$")
_XML_TEXT = re.compile(r">([^<>\n]*[A-Za-zÄÖÜäöüß]{3}[^<>\n]*)<")
_MARKER = re.compile(r"__[A-Z][A-Z0-9_]*__|@[A-Z][A-Z0-9_]*@")       # Platzhalter in Skriptvorlagen


def _line_items(line: str) -> list[str]:
    """Übersetzbare Stücke einer Skriptzeile – wie i18n.script sie zur Laufzeit sucht."""
    s = line.strip()
    if not s or s.startswith("#!"):
        return []
    m = _COMMENT.match(s)
    if m:
        return [_MARKER.sub("{0}", m.group(1))] if m.group(1) and _german(m.group(1)) else []
    out = [q.group(1) if q.group(1) is not None else q.group(2) for q in _QUOTED.finditer(s)]
    t = _TRAIL.search(_QUOTED.sub("''", s))
    if t:
        out.append(t.group(1))
    out += _XML_TEXT.findall(s)
    out = [o for o in out if _german(o) and re.search(r"[A-Za-zäöü]{3}", o)]
    if not out and _german(s) and not _CODEISH.search(re.sub(r"\{\d+\}", "x", s)):
        out.append(s)                                               # Textzeile (Ausgabe, Hinweis)
    return [_MARKER.sub("{0}", o) for o in out]


def _multiline(text: str, consts: set, patterns: set) -> None:
    """Mehrzeiliger Text (bei f-Strings mit {0}…): Stücke je Zeile, Platzhalter je Stück neu nummeriert."""
    for line in text.split("\n"):
        for item in _line_items(line):
            marks = re.findall(r"(?<!\{)\{(\d+)\}(?!\})", item)
            if marks:
                n = iter(range(len(marks)))
                patterns.add(re.sub(r"(?<!\{)\{\d+\}(?!\})", lambda _: "{%d}" % next(n), item))
            else:
                consts.add(item.replace("{{", "{").replace("}}", "}"))


def extract_scripts(root: Path = ROOT) -> tuple[set[str], set[str]]:
    """Mehrzeilige Zeichenketten im Server (Skripte, Konfigurationsdateien, Berichte)."""
    consts, patterns = set(), set()
    for path in sorted(root.glob("*.py")):
        if path.name in SKIP_FILES:
            continue
        tree = ast.parse(path.read_text(encoding="utf-8"))
        docs = {id(n.value) for n in ast.walk(tree) if isinstance(n, ast.Expr) and isinstance(n.value, ast.Constant)}
        inner = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.JoinedStr):
                inner.update(id(v) for v in node.values)
        for node in ast.walk(tree):
            if id(node) in docs or id(node) in inner:
                continue
            if isinstance(node, ast.JoinedStr):
                text = _template(node)
                if "\n" in text and not SQLISH.search(text):
                    _multiline(text, consts, patterns)
            elif isinstance(node, ast.Constant) and isinstance(node.value, str) and "\n" in node.value \
                    and not SQLISH.search(node.value):
                _multiline(node.value.replace("{", "{{").replace("}", "}}"), consts, patterns)
    return consts, patterns


AGENT_DIR = ROOT.parents[1] / "agent"
_PS_VAR = re.compile(r"\$\((?:[^()]|\([^()]*\))*\)|\$\{[^}]+\}|\$[A-Za-z_][\w]*(?::[\w]+)?(?:\.[A-Za-z_]\w*)*")
_JS_VAR = re.compile(r"\$\{[^}]*\}")
_JS_STR = re.compile(r"'((?:[^'\\\n]|\\.)*)'|\"((?:[^\"\\\n]|\\.)*)\"|`((?:[^`\\]|\\.)*)`")


def _numbered(text: str, rx: re.Pattern) -> str:
    n = iter(range(1000))
    return rx.sub(lambda _: "{%d}" % next(n), text.replace("{", "{{").replace("}", "}}"))


def extract_agents(root: Path = AGENT_DIR) -> tuple[set[str], set[str]]:
    """Texte der Agents, die als Job-Ausgabe, Diagnose oder Meldung beim Server ankommen."""
    consts, patterns = set(), set()
    py = root / "syschecker_agent.py"
    if py.exists():
        c, p = extract(root, files=[py])
        patterns |= p
        for text in c:                                  # "… %s …" % wert → Muster wie bei f-Strings
            if re.search(r"%[sdr]|%\.\d+f", text):
                n = iter(range(1000))
                patterns.add(re.sub(r"%(?:[sdr]|\.\d+f)", lambda _: "{%d}" % next(n),
                                    text.replace("{", "{{").replace("}", "}}").replace("%%", "%")))
            else:
                consts.add(text)
    for path, rx in ((root / "syschecker-agent.ps1", _PS_VAR), (root / "syschecker-agent-macos.js", _JS_VAR)):
        if not path.exists():
            continue
        for line in path.read_text(encoding="utf-8").splitlines():
            s = line.strip()
            if s.startswith(("#", "//")) or "Write-Verbose" in s:
                continue
            for m in _JS_STR.finditer(s):
                raw = next(g for g in m.groups() if g is not None)
                if path.suffix == ".ps1" and m.group(0)[0] == "'":
                    text = raw.replace("{", "{{").replace("}", "}}")  # -f-Formate: {0} bleibt Platzhalter
                    text = re.sub(r"\{\{(\d+)\}\}", r"{\1}", text)
                else:
                    text = _numbered(raw, rx)
                literal = re.sub(r"\{\d+\}", " ", text)
                if not (_german(literal) and re.search(r"[A-Za-zäöü]{3}", literal) and _wanted(text)):
                    continue
                if re.search(r"\{\d+\}", text):
                    patterns.add(text)
                else:
                    consts.add(text.replace("{{", "{").replace("}}", "}"))
    return consts, patterns - consts


def extract_openapi() -> set[str]:
    """API-Beschreibung (/api/docs): Absätze der Docstrings, wie i18n.translate_openapi sie nachschlägt."""
    import tempfile
    sys.path.insert(0, str(ROOT.parent))
    from syschecker_server import i18n
    from syschecker_server.config import Settings
    from syschecker_server.main import create_app
    with tempfile.TemporaryDirectory() as tmp:
        app = create_app(Settings(db_path=f"{tmp}/i18n.db", public_url="http://x", admin_user="admin",
                                  admin_password="i18n-check-only", enroll_token="x", api_token="x",
                                  boot_dir=f"{tmp}/boot", background_tasks=False, require_https=False,
                                  secure_cookies=False))
        spec = app.openapi()
    units: set[str] = set()

    def walk(o):
        if isinstance(o, dict):
            for k, v in o.items():
                if k in ("summary", "description", "title") and isinstance(v, str):
                    units.update(u for u in i18n.doc_units(v) if u and _german(u))
                else:
                    walk(v)
        elif isinstance(o, list):
            for v in o:
                walk(v)
    walk(spec)
    return units


def check() -> dict:
    catalog = json.loads(CATALOG.read_text(encoding="utf-8"))
    strings, patterns = catalog.get("strings", {}), catalog.get("patterns", {})
    consts, pats = extract()
    html_keys, t_consts, t_pats = extract_templates()
    for c, p in (extract_scripts(), extract_agents()):
        consts |= c
        pats |= p
    consts |= extract_openapi()
    consts |= t_consts
    pats |= t_pats - consts
    html = catalog.get("html", {})
    missing_s = sorted(c for c in consts if c not in strings and c.strip() and c.strip() not in strings
                       and not _identical(c))
    missing_p = sorted(p for p in pats if p not in patterns and not _identical(p))
    missing_h = sorted(k for k in html_keys if k not in html and not _identical(k))
    bad = sorted(p for p, en in patterns.items()
                 if sorted(re.findall(r"\{\d+\}", p)) != sorted(re.findall(r"\{\d+\}", en)))
    bad += sorted(k for k, en in html.items()
                  if sorted(re.findall(r"\{\d+\}", k)) != sorted(re.findall(r"\{\d+\}", en)))
    return {"missing_strings": missing_s, "missing_patterns": missing_p, "missing_html": missing_h,
            "placeholder_mismatch": bad}


def _identical(text: str) -> bool:
    """Texte, die im Englischen gleich bleiben (Eigennamen, Header) – im Katalog bewusst nicht eingetragen."""
    return text in IDENTICAL or text.strip() in IDENTICAL


IDENTICAL = set(json.loads((ROOT / "locale" / "identical.json").read_text(encoding="utf-8"))) \
    if (ROOT / "locale" / "identical.json").exists() else set()


def main() -> int:
    result = check()
    if "--json" in sys.argv:
        print(json.dumps({"strings": {s: "" for s in result["missing_strings"]},
                          "patterns": {p: "" for p in result["missing_patterns"]},
                          "html": {h: "" for h in result["missing_html"]}}, ensure_ascii=False, indent=1))
    else:
        for key, items in result.items():
            for item in items:
                print(f"{key}: {item!r}")
        total = sum(len(v) for v in result.values())
        print("ok – Katalog vollständig" if not total else f"{total} Einträge offen")
    return 1 if any(result.values()) else 0


if __name__ == "__main__":
    sys.exit(main())
