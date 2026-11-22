"""Maschinen aufnehmen → Bestehende Maschine: fertige Befehle für Linux, Windows (Server/Client) und macOS."""

from syschecker_server import enrollment


def test_existing_machine_commands_for_all_platforms(app, web):
    db = app.state.db
    page = web.get("/provisioning").text
    import html as _h
    page = _h.unescape(page)
    enroll, client = db.get_setting("enroll_token"), enrollment.client_token(db)
    assert f"install.sh?token={enroll}" in page                                      # Linux
    assert "/windows/install-agent.ps1" in page and f"-Token '{enroll}'" in page   # Windows-Server
    assert f"-Token '{client}'" in page                                      # Windows-Arbeitsplatz
    assert "/macos/install.sh" in page and f"--token '{client}'" in page     # Mac
    assert "iPhone und iPad" in page and "Proxmox-Nodes" in page
