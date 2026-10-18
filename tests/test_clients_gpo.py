"""Client-Token, GPO-Skript und automatische Freigabe (aktiviert im AD + aus einem Client-Netz)."""

import os
import subprocess

import pytest
from fastapi.testclient import TestClient

from syschecker_server import discovery, enrollment
from test_windows_agent import PWSH, win_report


def register(client, token, name):
    r = client.post("/api/v1/agent/enroll", json={"enroll_token": token, "machine_id": f"win-{name}",
                                                  "hostname": name})
    assert r.status_code == 200, r.text
    return r.json()


AD_STATE: dict = {}


def ad_knows(db, *names, enabled=True):
    """Wie ein AD-Abgleich: immer der vollständige Stand (fehlende Rechner gelten als gelöscht)."""
    AD_STATE.setdefault(id(db), {}).update({n: enabled for n in names})
    discovery.ingest_ad(db, [{"hostname": n, "fqdn": f"{n}.firma.lan", "os": "Windows 11 Pro",
                              "dn": f"CN={n},OU=Clients,DC=firma,DC=lan", "enabled": e, "last_logon": None}
                             for n, e in AD_STATE[id(db)].items()])


def test_client_token_auto_approve(app, client, api, web):
    db = app.state.db
    token = api.get("/api/v1/clients/enroll").json()["token"]
    assert token.startswith("ct_") and token == enrollment.client_token(db)
    api.put("/api/v1/settings/clients", json={"ad_auto_approve": True})
    ad_knows(db, "pc-0815")
    ad_knows(db, "pc-alt", enabled=False)
    ok = register(client, token, "pc-0815")
    assert not ok.get("pending")
    host = db.get_host(ok["host_id"])
    assert host["role"] == "client" and host["enrolled_as"] == "client"
    a = TestClient(app)
    a.headers["Authorization"] = f"Bearer {ok['agent_token']}"
    a.post("/api/v1/agent/report", json=win_report("pc-0815", updates=[]))   # meldet sogar Windows Server …
    assert db.get_host(ok["host_id"])["role"] == "server"                     # … dann gewinnt die Edition
    # nicht (aktiviert) im AD -> Freigabe nötig, Grund in der Meldung
    for name in ("pc-alt", "fremd-pc"):
        assert register(client, token, name)["pending"] is True
    pend = {p["hostname"]: p for p in db.list_pending()}
    assert set(pend) == {"pc-alt", "fremd-pc"} and pend["pc-alt"]["enrolled_as"] == "client"
    hid = db.approve_pending(pend["fremd-pc"]["id"])
    assert db.get_host(hid)["role"] == "client"
    # Client-Netze gesetzt: Anfrage von außerhalb wartet
    api.put("/api/v1/settings/clients", json={"networks": "10.20.0.0/16"})
    ad_knows(db, "pc-0816")
    assert register(client, token, "pc-0816")["pending"] is True
    # automatische Freigabe aus: alles wartet
    api.put("/api/v1/settings/clients", json={"networks": "", "ad_auto_approve": False})
    ad_knows(db, "pc-0817")
    assert register(client, token, "pc-0817")["pending"] is True
    # Token neu erzeugen: altes gilt nicht mehr
    new = api.post("/api/v1/clients/token/rotate").json()["token"]
    assert new != token
    r = client.post("/api/v1/agent/enroll", json={"enroll_token": token, "machine_id": "x", "hostname": "x"})
    assert r.status_code == 403
    assert client.get(f"/install.sh?token={new}").status_code == 200       # Linux-Einzeiler mit Client-Token


def test_gpo_page_and_script(app, client, web, api):
    page = web.get("/clients/gpo").text
    token = enrollment.client_token(app.state.db)
    assert token in page and "Domänencomputer" in page and "-ExecutionPolicy Bypass -File" in page
    r = web.get("/clients/gpo/syschecker-gpo.ps1")
    text = r.content.decode("utf-8-sig")
    assert r.content.startswith(b"\xef\xbb\xbf") and f"$Token = '{token}'" in text
    assert "attachment" in r.headers["content-disposition"]
    assert api.get("/api/v1/clients/gpo-script").content == r.content
    v = client.get("/windows/agent-version").json()["version"]
    assert v.endswith("-win")
    # nur Admins
    from test_users import make_user
    make_user(web, "op", "operator")
    c = TestClient(app)
    c.post("/login", data={"username": "op", "password": "langes-passwort-1"})
    assert c.get("/clients/gpo").status_code == 403
    assert c.get("/clients/gpo/syschecker-gpo.ps1").status_code == 403


@pytest.mark.skipif(not PWSH, reason="PowerShell (pwsh) nicht installiert")
def test_gpo_script_parses_and_version_compare(app, web, tmp_path):
    text = web.get("/clients/gpo/syschecker-gpo.ps1").content.decode("utf-8-sig")
    f = tmp_path / "gpo.ps1"
    f.write_text(text, encoding="utf-8")
    probe = tmp_path / "probe.ps1"
    # Funktionen aus dem Skript laden (ohne den Hauptteil) und den Versionsvergleich prüfen
    head = text.split("try {")[0].replace("New-Item -ItemType Directory -Force -Path $Dir | Out-Null", "")
    probe.write_text(head + "\n\"$((Get-AgentVersion \"`$AgentVersion = '0.11.0-win'\") -lt [version]'0.12.0')\"\n"
                     "$e=$null; [void][System.Management.Automation.Language.Parser]::ParseFile('" + str(f)
                     + "',[ref]$null,[ref]$e); \"errors=$($e.Count)\"\n", encoding="utf-8")
    r = subprocess.run([PWSH, "-NoProfile", "-File", str(probe)], capture_output=True, text=True, timeout=60,
                       env=dict(os.environ, ProgramData=str(tmp_path), ProgramFiles=str(tmp_path)))
    assert "True" in r.stdout and "errors=0" in r.stdout, r.stdout + r.stderr
