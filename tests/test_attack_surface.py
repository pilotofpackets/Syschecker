"""Angriffsfläche (docs/angriffsflaeche.md): aktuell, und jede Route ohne Anmelde-Abhängigkeit ist bewusst eingeordnet."""

import importlib.util
import os
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _gen():
    spec = importlib.util.spec_from_file_location("gen_attack_surface", os.path.join(ROOT, "tools", "gen_attack_surface.py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_document_is_current():
    r = subprocess.run([sys.executable, os.path.join(ROOT, "tools", "gen_attack_surface.py"), "--check"],
                       capture_output=True, text=True)
    assert r.returncode == 0, "docs/angriffsflaeche.md ist veraltet – python tools/gen_attack_surface.py ausführen"


def test_every_unauthenticated_route_is_classified():
    text = _gen().build()
    assert "ohne Anmeldung / eigene Prüfung |" not in text, \
        "Neue Route ohne Anmelde-Abhängigkeit – in tools/gen_attack_surface.py (OWN_CHECK) einordnen und prüfen"
    assert "| POST | `/api/v1/agent/report` | ingest + web | Host |" in text
    assert "| DELETE | `/api/v1/users/{username}` | web | admin |" in text
