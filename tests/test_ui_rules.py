"""Abmachungen für die Oberfläche, die in jeder Vorlage gelten."""

import re
from pathlib import Path

import pytest

TPL = Path(__file__).resolve().parent.parent / "server" / "syschecker_server" / "templates"
FILES = sorted(TPL.glob("*.html"))
# Mehrzeilig bleibt nur, was wirklich ein Text ist: Schlüssel/Zertifikate, Notizen, Nachrichten, fremde Konfiguration
FREE_TEXT = re.compile(r'name="[^"]*(key|pem|cert|note|message|reason|text|comment|config|rclone|description|body|cmd|script|_ca)[^"]*"')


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
