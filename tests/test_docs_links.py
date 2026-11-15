"""Doku: alle relativen Links in README, INSTALL und docs/ (auch docs/en/) zeigen auf vorhandene Dateien."""

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
LINK = re.compile(r"\]\(([^)\s]+)\)")


def test_relative_links_exist():
    files = [ROOT / "README.md", ROOT / "INSTALL.md", ROOT / "SECURITY.md", *sorted((ROOT / "docs").rglob("*.md"))]
    broken = []
    for f in files:
        for target in LINK.findall(f.read_text(encoding="utf-8")):
            if target.startswith(("http://", "https://", "mailto:", "#")):
                continue
            path = target.split("#", 1)[0]
            if path and not (f.parent / path).resolve().exists():
                broken.append(f"{f.relative_to(ROOT)} → {target}")
    assert not broken, broken


def test_english_docs_present():
    en = ROOT / "docs" / "en"
    for name in ("README.md", "INSTALL.md", "security.md", "architecture.md", "oncall.md", "api.md"):
        text = (en / name).read_text(encoding="utf-8")
        assert len(text) > 1000 and "ü" not in text.split("\n", 3)[0], name
