"""Keine Emoji in der Oberfläche: im sichtbaren Text einheitliche SVG-Symbole, in Attributen, Auswahllisten und
Seitentiteln nur der Text, Skripte bleiben unberührt."""

import re

from syschecker_server import emojiicons, web

EMOJI = re.compile("(" + "|".join(re.escape(k) for k in emojiicons.MAP) + ")")


def test_process_text_attributes_options_scripts():
    html = ('<title>⚠ Test</title><p title="🔒 geheim">🔒 verschlüsselt ✓</p>'
            '<select><option>⚠ kaputt</option></select><script>x = "✓";</script><textarea>🛡</textarea>')
    out = emojiicons.process(html, web.templates.env)
    assert "<title>Test</title>" in out and 'title="geheim"' in out and "<option>kaputt</option>" in out
    assert out.count('class="ico ico-emoji"') == 2 and " verschlüsselt " in out
    assert '<script>x = "✓";</script>' in out and "<textarea>🛡</textarea>" in out


def test_pages_show_no_emoji(web):
    for url in ("/", "/vm-policies", "/proxmox-health", "/jobs", "/health", "/settings/update", "/backups"):
        page = web.get(url).text
        visible = re.sub(r"<script.*?</script>|<textarea.*?</textarea>", "", page, flags=re.S)
        assert not EMOJI.search(visible), (url, EMOJI.findall(visible)[:5])
