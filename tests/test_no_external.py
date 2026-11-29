"""Alles lokal: Die Oberfläche lädt nichts aus dem Internet (keine Web-Schriften, kein CDN), und eine
Content-Security-Policy sorgt dafür, dass der Browser es auch künftig nicht täte."""

import pathlib
import re

ROOT = pathlib.Path(__file__).resolve().parents[1] / "server" / "syschecker_server"
EXTERNAL = re.compile(r"""(<script[^>]+src=|<link[^>]+href=|<img[^>]+src=|<iframe[^>]+src=|url\(|@import)\s*["']?(https?:)?//""",
                      re.I)


def test_templates_and_css_load_nothing_from_outside():
    hits = []
    for p in list((ROOT / "templates").glob("*.html")) + list((ROOT / "static").glob("*.css")):
        for i, line in enumerate(p.read_text(encoding="utf-8").splitlines(), 1):
            if EXTERNAL.search(line):
                hits.append(f"{p.name}:{i}: {line.strip()[:120]}")
    assert not hits, "externe Ressourcen:\n" + "\n".join(hits)


def test_csp_header_and_local_api_docs(web):
    r = web.get("/")
    csp = r.headers.get("content-security-policy", "")
    assert "default-src 'self'" in csp and "font-src 'self'" in csp and "http" not in csp
    docs = web.get("/api/docs").text
    assert "/static/swagger/swagger-ui-bundle.js" in docs and "/static/swagger/swagger-ui.css" in docs
    assert "cdn.jsdelivr" not in docs and "fastapi.tiangolo.com" not in docs
    assert web.get("/static/swagger/swagger-ui-bundle.js").status_code == 200
