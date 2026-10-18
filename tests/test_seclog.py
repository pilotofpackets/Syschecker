"""Sicherheitsprotokolle der Hosts: Erfassung im Linux-, Windows- und macOS-Agent, Speichern, Melden, Weiterleiten."""

import json
import os
import shutil
import subprocess
import time

import pytest
from fastapi.testclient import TestClient

import syschecker_agent
from conftest import enroll, make_report
from syschecker_server import seclog
from test_windows_agent import PWSH, REPO

AGENT_JS = os.path.join(REPO, "agent", "syschecker-agent-macos.js")


def test_linux_rules():
    m = syschecker_agent.match_security_line
    e = m("sshd-session", "Failed password for invalid user admin from 203.0.113.9 port 4711 ssh2")
    assert (e["kind"], e["user"], e["source"]) == ("login_failed", "admin", "203.0.113.9")
    e = m("sshd", "Accepted publickey for anna from 10.0.0.5 port 50022 ssh2: ED25519 SHA256:abc")
    assert (e["kind"], e["user"], e["source"]) == ("login_remote", "anna", "10.0.0.5")
    assert m("sudo", "    bob : 3 incorrect password attempts ; TTY=pts/0 ; PWD=/home/bob ; USER=root ; "
                     "COMMAND=/bin/bash")["user"] == "bob"
    assert m("useradd", "new user: name=mallory, UID=1005, GID=1005, home=/home/mallory, shell=/bin/bash")["kind"] == \
        "user_created"
    assert m("usermod", "add 'mallory' to group 'sudo'")["kind"] == "admin_added"
    assert m("usermod", "add 'mallory' to shadow group 'sudo'") is None                 # nicht doppelt
    assert m("usermod", "add 'mallory' to group 'audio'") is None
    assert m("gpasswd", "user mallory added by root to group wheel")["kind"] == "admin_added"
    assert m("passwd", "pam_unix(passwd:chauthtok): password changed for anna")["user"] == "anna"
    assert m("sshd", "pam_faillock(sshd:auth): Consecutive login failures for user anna account temporarily "
                     "locked")["kind"] == "account_locked"
    assert m("cron", "Failed password for x from 1.2.3.4") is None                     # falsches Programm


def test_linux_collect_journal_and_file(monkeypatch, tmp_path):
    now = 1760000000
    lines = [{"__REALTIME_TIMESTAMP": str((now - 7200) * 10**6), "SYSLOG_IDENTIFIER": "sshd",
              "MESSAGE": "Failed password for root from 1.2.3.4 port 1 ssh2"},                  # vor since
             {"__REALTIME_TIMESTAMP": str((now - 60) * 10**6), "SYSLOG_IDENTIFIER": "sshd",
              "MESSAGE": "Failed password for root from 1.2.3.4 port 1 ssh2"},
             {"__REALTIME_TIMESTAMP": str((now - 30) * 10**6), "SYSLOG_IDENTIFIER": "sshd",
              "MESSAGE": "Connection closed by 1.2.3.4"},
             {"__REALTIME_TIMESTAMP": str((now - 10) * 10**6), "SYSLOG_IDENTIFIER": "useradd",
              "MESSAGE": list(b"new user: name=eve, UID=1006")}]
    calls = []

    def fake_run(cmd, timeout=600, env=None, check=False):
        calls.append(cmd)
        return 0, "\n".join(json.dumps(x) for x in lines), ""
    monkeypatch.setattr(syschecker_agent, "run", fake_run)
    monkeypatch.setattr(syschecker_agent.shutil, "which", lambda n: "/usr/bin/" + n)
    state = {"seclog_since_us": (now - 3600) * 10**6}
    ev = syschecker_agent.get_security_events(state, now)
    assert [(e["kind"], e["user"], e["ts"]) for e in ev] == [("login_failed", "root", now - 60),
                                                             ("user_created", "eve", now - 10)]
    assert calls[0][:5] == ["journalctl", "-o", "json", "--no-pager", "--since"] and "-t" in calls[0]
    assert state["seclog_pending"]["since_us"] == (now - 10) * 10**6 and state["seclog_since_us"] == (now - 3600) * 10**6
    # ohne journald: auth.log ab der gemerkten Stelle
    monkeypatch.setattr(syschecker_agent.shutil, "which", lambda n: None)
    log = tmp_path / "auth.log"
    log.write_text("Oct 18 10:00:00 pc sshd[12]: Failed password for anna from 10.0.0.9 port 1 ssh2\n")
    real_exists = os.path.exists
    monkeypatch.setattr(syschecker_agent.os.path, "exists", lambda p: p == "/var/log/auth.log" or real_exists(p))
    real_stat, real_open = os.stat, open
    monkeypatch.setattr(syschecker_agent.os, "stat", lambda p: real_stat(log if p == "/var/log/auth.log" else p))
    monkeypatch.setattr("builtins.open", lambda p, *a, **k: real_open(log if p == "/var/log/auth.log" else p, *a, **k))
    state = {}
    assert syschecker_agent.get_security_events(state, now) == []                   # erstes Mal: ab jetzt
    state["seclog_file"] = state.pop("seclog_pending")["file"]
    with real_open(log, "a") as fh:
        fh.write("2026-10-18T10:01:00.000+02:00 pc sudo[13]:     anna : 1 incorrect password attempt ; TTY=pts/0\n")
    ev = syschecker_agent.get_security_events(state, now)
    assert [(e["kind"], e["user"]) for e in ev] == [("sudo_failed", "anna")]


def test_server_ingest_notify_forward(app, client, api, web, monkeypatch):
    db = app.state.db
    api.put("/api/v1/settings/forward", json={"syslog_enabled": True, "syslog_host": "127.0.0.1", "syslog_port": 5514})
    sent = []
    real = app.state.notifier
    monkeypatch.setattr(real, "emit", lambda *a, **k: sent.append(a))
    creds = enroll(client, "web01")
    a = TestClient(app)
    a.headers["Authorization"] = f"Bearer {creds['agent_token']}"
    resp = a.post("/api/v1/agent/report", json=make_report("web01")).json()
    assert resp["collect_seclog"] is True
    now = int(time.time())
    rep = make_report("web01")
    rep["security_events"] = [{"ts": now - 5, "kind": "login_failed", "user": "root", "source": "1.2.3.4",
                               "message": "sshd: Failed password for root"} for _ in range(12)] + [
        {"ts": now - 3, "kind": "admin_added", "user": "mallory", "message": "usermod: add 'mallory' to group 'sudo'"},
        {"ts": now, "kind": "erfunden", "message": "x"},
        {"ts": now - 10**8, "kind": "user_created", "user": "eve", "message": "alt\x07"}]
    a.post("/api/v1/agent/report", json=rep)
    rows = seclog.entries(db, creds["host_id"])
    assert len(rows) == 14 and {r["kind"] for r in rows} == {"login_failed", "admin_added", "user_created"}
    old = next(r for r in rows if r["kind"] == "user_created")
    assert old["ts"] >= now - 7 * 86400 - 5 and "\x07" not in old["message"]          # Zeit begrenzt, bereinigt
    outbox = [json.loads(r["payload"]) for r in db.query("SELECT payload FROM log_outbox")]
    hostlog = [p for p in outbox if p["type"] == "hostlog"]
    assert len(hostlog) == 14 and hostlog[0]["host"] == "web01"
    # Meldung: Admin-Rechte + Häufung (Schwelle 10)
    from syschecker_server import notify
    assert "host_security" in notify.EVENTS
    msgs = [x for x in sent if x[0] == "host_security"]
    assert len(msgs) == 1 and "mallory" in msgs[0][2] and "12 fehlgeschlagene Anmeldungen" in msgs[0][2]
    # Seiten und API
    page = web.get("/seclog").text
    assert "Admin-Rechte vergeben" in page and "mallory" in page
    assert "Sicherheitsprotokoll" in web.get(f"/hosts/{creds['host_id']}?tab=vulns").text
    assert len(api.get("/api/v1/seclog?kind=admin_added").json()) == 1
    assert api.get("/api/v1/seclog?kind=x").status_code == 400
    assert api.get("/api/v1/seclog?days=3").status_code == 400
    assert 'syschecker_seclog_events_24h{kind="login_failed"} 12' in api.get("/api/v1/metrics").text
    # ausgeschaltet: Agent soll nicht mehr sammeln, Einträge werden ignoriert
    r = api.put("/api/v1/settings/seclog", json={"enabled": False, "keep_days": 1})
    assert r.status_code == 200 and r.json()["enabled"] is False
    resp = a.post("/api/v1/agent/report", json=rep).json()
    assert "collect_seclog" not in resp and len(seclog.entries(db, creds["host_id"])) == 14
    assert api.put("/api/v1/settings/seclog", json={"keep_days": "x"}).status_code == 400
    db.execute("UPDATE host_seclog SET ts = ts - 2 * 86400")
    assert seclog.cleanup(db) == 14


@pytest.mark.skipif(not PWSH, reason="PowerShell (pwsh) nicht installiert")
def test_windows_event_mapping(tmp_path):
    agent = os.path.join(REPO, "agent", "syschecker-agent.ps1")
    script = f""". '{agent}'
$cases = @(
  @(4625, @{{ TargetDomainName = 'FIRMA'; TargetUserName = 'anna'; IpAddress = '10.0.0.66' }}),
  @(4624, @{{ TargetDomainName = 'FIRMA'; TargetUserName = 'anna'; IpAddress = '10.0.0.66'; LogonType = '3' }}),
  @(4624, @{{ TargetDomainName = 'FIRMA'; TargetUserName = 'anna'; IpAddress = '10.0.0.66'; LogonType = '10' }}),
  @(4732, @{{ TargetSid = 'S-1-5-32-544'; TargetUserName = 'Administratoren'; MemberSid = 'S-1-5-21-1-1104'; MemberName = '-' }}),
  @(4728, @{{ TargetSid = 'S-1-5-21-1-512'; TargetUserName = 'Domänen-Admins'; MemberName = 'CN=Eve,DC=firma' }}),
  @(4732, @{{ TargetSid = 'S-1-5-32-555'; TargetUserName = 'Remotedesktopbenutzer'; MemberName = 'CN=Bob,DC=firma' }}),
  @(1102, @{{ SubjectUserName = 'admin' }}),
  @(1117, @{{ 'Threat Name' = 'Trojan:Win32/Wacatac'; 'Detection User' = 'FIRMA\\anna' }}),
  @(9999, @{{}}))
foreach ($c in $cases) {{ $r = ConvertTo-SecurityEvent ([pscustomobject]@{{ Id = $c[0] }}) $c[1]
  if ($r) {{ "$($r.kind)|$($r.user)|$($r.source)" }} else {{ 'NULL' }} }}
"""
    (tmp_path / "t.ps1").write_text(script, encoding="utf-8")
    r = subprocess.run([PWSH, "-NoProfile", "-File", str(tmp_path / "t.ps1")], capture_output=True, text=True,
                       timeout=120, env=dict(os.environ, ProgramData=str(tmp_path)))
    assert r.stdout.split("\n")[:9] == [
        "login_failed|FIRMA\\anna|10.0.0.66", "NULL", "login_remote|FIRMA\\anna|10.0.0.66",
        "admin_added|S-1-5-21-1-1104|Administratoren", "admin_added|CN=Eve,DC=firma|Domänen-Admins",
        "group_added|CN=Bob,DC=firma|Remotedesktopbenutzer", "log_cleared|admin|", "malware|FIRMA\\anna|Trojan:Win32/Wacatac",
        "NULL"], r.stdout + r.stderr


@pytest.mark.skipif(not shutil.which("node"), reason="node nicht installiert")
def test_macos_log_parsing():
    lines = "\n".join(json.dumps(x) for x in [
        {"timestamp": "2026-10-18 10:00:01.123456+0200", "processImagePath": "/usr/sbin/sshd",
         "eventMessage": "Failed password for invalid user admin from 203.0.113.9 port 51234 ssh2"},
        {"timestamp": "2026-10-18 10:00:02.0+0200", "processImagePath": "/usr/bin/sudo",
         "eventMessage": "   anna : 3 incorrect password attempts ; TTY=ttys000"},
        {"timestamp": "2026-10-18 10:00:03.0+0200", "processImagePath": "/usr/libexec/opendirectoryd",
         "eventMessage": "Failed to authenticate user <bob> (error: 5000)."},
        {"timestamp": "x", "processImagePath": "/usr/sbin/sshd", "eventMessage": "Connection closed"}]) + "\nkaputt"
    script = "const a = require(process.argv[1]); process.stdout.write(JSON.stringify(a.parseSecurityLog(process.argv[2])));"
    r = subprocess.run(["node", "-e", script, AGENT_JS, lines], capture_output=True, text=True, timeout=60)
    ev = json.loads(r.stdout)
    assert [(e["kind"], e["user"], e["source"]) for e in ev] == [
        ("login_failed", "admin", "203.0.113.9"), ("sudo_failed", "anna", ""), ("login_failed", "bob", "")]
    assert ev[0]["ts"] == 1792310401


def test_linux_cursor_only_after_confirmed_report(tmp_path):
    state = {"collect_seclog": True, "seclog_since_us": 1, "seclog_pending": {"since_us": 99}}
    cfg = {"state_file": str(tmp_path / "state.json")}
    syschecker_agent._after_report(cfg, state, {"security_events": []}, {"collect_seclog": True})
    assert state["seclog_since_us"] == 99 and "seclog_pending" not in state
    syschecker_agent._after_report(cfg, state, {}, {})                         # Server will nichts mehr
    assert state["collect_seclog"] is False
