#!/usr/bin/env python3
"""Englischen Katalog der API prüfen: findet deutsche Texte im Server-Code ohne Übersetzung in locale/en.json.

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
SKIP_FILES = {"metrics.py", "baseinstall.py", "i18n.py"}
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


def _wanted(text: str) -> bool:
    if "\n" in text or len(text) > 400 or len(text) < 2 or SQLISH.search(text):
        return False
    if re.fullmatch(r"[\w.-]+", text) and not re.search(r"[A-ZÄÖÜäöüß]", text):
        return False
    return True


def extract(root: Path = ROOT) -> tuple[set[str], set[str]]:
    consts, patterns = set(), set()
    for path in sorted(root.glob("*.py")):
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
                if GER.search(literal) and re.search(r"[A-Za-zäöü]{3}", literal) and _wanted(text):
                    patterns.add(text)
            elif isinstance(node, ast.Constant) and isinstance(node.value, str):
                text = node.value
                if _wanted(text) and (GER.search(text) or (
                        re.fullmatch(r"[A-ZÄÖÜ][a-zäöüß]+(?:[ -/][A-Za-zäöüß]+)*", text) and len(text) > 3)):
                    consts.add(text)
    return consts, patterns - consts


def check() -> dict:
    catalog = json.loads(CATALOG.read_text(encoding="utf-8"))
    strings, patterns = catalog.get("strings", {}), catalog.get("patterns", {})
    consts, pats = extract()
    missing_s = sorted(c for c in consts if c not in strings and c.strip() and c.strip() not in strings
                       and not _identical(c))
    missing_p = sorted(p for p in pats if p not in patterns)
    bad = sorted(p for p, en in patterns.items()
                 if sorted(re.findall(r"\{\d+\}", p)) != sorted(re.findall(r"\{\d+\}", en)))
    return {"missing_strings": missing_s, "missing_patterns": missing_p, "placeholder_mismatch": bad}


def _identical(text: str) -> bool:
    """Texte, die im Englischen gleich bleiben (Eigennamen, Header) – im Katalog bewusst nicht eingetragen."""
    return text.strip() in IDENTICAL


IDENTICAL = set(json.loads((ROOT / "locale" / "identical.json").read_text(encoding="utf-8"))) \
    if (ROOT / "locale" / "identical.json").exists() else set()


def main() -> int:
    result = check()
    if "--json" in sys.argv:
        print(json.dumps({"strings": {s: "" for s in result["missing_strings"]},
                          "patterns": {p: "" for p in result["missing_patterns"]}}, ensure_ascii=False, indent=1))
    else:
        for key, items in result.items():
            for item in items:
                print(f"{key}: {item!r}")
        total = sum(len(v) for v in result.values())
        print("ok – Katalog vollständig" if not total else f"{total} Einträge offen")
    return 1 if any(result.values()) else 0


if __name__ == "__main__":
    sys.exit(main())
