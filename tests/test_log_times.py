"""Protokolle (Bauplan, Rollout, Update-Prüfung, Wiederherstellung): Uhrzeiten in der Zeitzone des Benutzers."""

import time
from zoneinfo import ZoneInfo

from syschecker_server import usertz

from datetime import datetime, timezone

TS = int(datetime(2026, 7, 13, 19, 16, 42, tzinfo=timezone.utc).timestamp())   # = 21:16:42 Berlin (Sommerzeit)


def test_stamped_lines_in_user_zone():
    text = f"@{TS} Klone Template 9001\n@{TS}d Welle 1 gestartet\nohne Zeit"
    out = usertz.log_text(text, tz=ZoneInfo("Europe/Berlin"))
    assert out.split("\n") == ["21:16:42 Klone Template 9001", "13.07.2026 21:16 Welle 1 gestartet", "ohne Zeit"]
    assert usertz.log_text(text, tz=ZoneInfo("UTC")).startswith("19:16:42 ")
    assert usertz.stamp().startswith("@") and abs(int(usertz.stamp()[1:-1]) - time.time()) < 5


def test_legacy_lines_shifted(monkeypatch):
    """Alte Zeilen „19:16:42 …“ wurden in der Zeitzone des Server-Prozesses geschrieben (hier UTC)."""
    monkeypatch.setenv("TZ", "UTC")
    time.tzset()
    try:
        out = usertz.log_text("19:16:42 Klone Template\n13.07. 19:16 Welle", TS, ZoneInfo("Europe/Berlin"))
        assert out == "21:16:42 Klone Template\n13.07.2026 21:16 Welle"
    finally:
        monkeypatch.delenv("TZ")
        time.tzset()


def test_plan_log_shown_in_account_zone(app, web, api):
    db = app.state.db
    db.execute("INSERT INTO host_plans(hostname, method, plan_json, status, created_by, created_at, updated_at, log) "
               "VALUES('lxapp01', 'proxmox', '{\"hostname\": \"lxapp01\"}', 'geplant', 'admin', ?, ?, ?)",
               (TS, TS, f"@{TS} Klone Template 9001 auf pve als VM 105 (lxapp01)\n"))
    pid = db.one("SELECT id FROM host_plans WHERE hostname = 'lxapp01'")["id"]
    web.post("/account/timezone", data={"timezone": "Europe/Berlin"})
    assert web.get(f"/plans/{pid}/live").json()["log"].startswith("21:16:42 Klone Template 9001")
    web.post("/account/timezone", data={"timezone": "UTC"})
    assert web.get(f"/plans/{pid}/live").json()["log"].startswith("19:16:42 ")
    db.plan_log(pid, "neu")
    assert db.get_plan(pid)["log"].splitlines()[-1].startswith("@")                    # gespeichert in UTC
