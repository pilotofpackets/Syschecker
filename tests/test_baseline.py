"""Sicherheits-Grundcheck: Prüfungen, Punktzahl, Ausnahmen, Meldung bei Verschlechterung."""

import pytest
from fastapi.testclient import TestClient

import syschecker_agent as agent
from conftest import enroll, make_report
from syschecker_server import baseline, notify

GOOD_SSH = {"permitrootlogin": "no", "passwordauthentication": "no", "kbdinteractiveauthentication": "no",
            "permitemptypasswords": "no", "x11forwarding": "no"}


def rep(name, ssh=None, fw=True, users=None, ports=None, ntp=True, autoupdate=True, **kw):
    r = make_report(name, **kw)
    r["hardening"] = {"sshd": dict(ssh or GOOD_SSH), "sshd_source": "sshd -T", "ntp_synced": ntp}
    r["users"] = users if users is not None else [
        {"name": "root", "uid": 0, "gid": 0, "shell": "/bin/bash", "password": "set", "admin": True},
        {"name": "anna", "uid": 1000, "gid": 1000, "shell": "/bin/bash", "password": "locked", "admin": True}]
    r["net"] = {"interfaces": [], "routes": [], "listening": ports or [],
                "firewall": {"type": "nftables", "active": fw, "default_in": "drop", "rules": []}}
    r["autoupdate"] = {"tool": "unattended-upgrades", "enabled": autoupdate}
    return r


@pytest.fixture
def host(app, client):
    creds = enroll(client, "web01")
    a = TestClient(app)
    a.headers["Authorization"] = f"Bearer {creds['agent_token']}"
    return creds["host_id"], a


def checks(db, hid):
    return {c["id"]: c for c in baseline.evaluate(db, db.get_host(hid))["checks"]}


def test_good_host_scores_high(app, host, web):
    db = app.state.db
    hid, a = host
    a.post("/api/v1/agent/report", json=rep("web01", updates=[]))
    c = checks(db, hid)
    assert all(c[k]["status"] == "pass" for k in ("ssh_root", "ssh_password", "ssh_empty", "firewall", "autoupdate",
                                                   "empty_passwords", "uid0", "patches", "vulns", "ntp", "x11"))
    assert db.get_host(hid)["baseline_score"] == 100
    page = web.get(f"/hosts/{hid}?tab=baseline").text
    assert "Sicherheits-Grundcheck" in page and "100/100" in page
    assert "web01" in web.get("/baseline").text


def test_bad_host_and_notification(app, host, web):
    db = app.state.db
    cfg = notify.load_config(db)
    cfg["slack"].update(enabled=True, webhook_url="https://example.invalid/hook")
    notify.save_config(db, cfg)
    hid, a = host
    a.post("/api/v1/agent/report", json=rep("web01"))
    assert not db.query("SELECT * FROM notifications WHERE kind = 'baseline'")         # erster Stand: keine Meldung
    bad = rep("web01", ssh={"permitrootlogin": "yes", "passwordauthentication": "yes", "permitemptypasswords": "no",
                            "x11forwarding": "yes"}, fw=False, ntp=False, autoupdate=False,
              users=[{"name": "root", "uid": 0, "password": "set"}, {"name": "toor", "uid": 0, "password": "empty"}],
              ports=[{"proto": "tcp", "address": "0.0.0.0", "port": 23, "process": "telnetd"},
                     {"proto": "tcp", "address": "127.0.0.1", "port": 21, "process": "ftp"}])
    a.post("/api/v1/agent/report", json=bad)
    c = checks(db, hid)
    for k in ("ssh_root", "ssh_password", "firewall", "autoupdate", "empty_passwords", "uid0", "insecure_services",
              "ntp"):
        assert c[k]["status"] == "fail", k
    assert "Telnet (23)" in c["insecure_services"]["detail"] and "FTP" not in c["insecure_services"]["detail"]
    assert c["x11"]["status"] == "partial" and c["patches"]["status"] == "partial"
    score = db.get_host(hid)["baseline_score"]
    assert score < 40
    note = db.one("SELECT * FROM notifications WHERE kind = 'baseline'")
    assert "Grundschutz verletzt" in note["title"] and "Firewall aktiv" in note["title"] and "toor" in note["body"]
    a.post("/api/v1/agent/report", json=bad)                                          # unverändert: nicht nochmal
    assert db.one("SELECT COUNT(*) AS n FROM notifications WHERE kind = 'baseline'")["n"] == 1
    # Ausnahme mit Begründung: zählt nicht mehr
    r = web.post(f"/hosts/{hid}/baseline/exception", data={"check_id": "firewall", "reason": ""})
    assert "Begründung" in r.text
    web.post(f"/hosts/{hid}/baseline/exception", data={"check_id": "firewall", "reason": "Firewall davor (pfSense)"})
    assert db.get_host(hid)["baseline_score"] > score
    assert checks(db, hid)["firewall"]["excepted"] == "Firewall davor (pfSense)"
    page = web.get("/baseline").text
    assert "pfSense" in page and "Firewall eingeschaltet" in page          # verständlicher Titel der Prüfung
    web.post(f"/hosts/{hid}/baseline/exception", data={"check_id": "firewall", "remove": "1"})
    assert checks(db, hid)["firewall"]["excepted"] is None
    # Prüfung global abschalten
    web.post("/baseline/settings", data={"enabled": [k for k in baseline.CHECKS if k != "ntp"]})
    assert "ntp" not in checks(db, hid)
    # in Patch-Bericht und CSV
    csv = web.get("/export/hosts.csv").content.decode("utf-8-sig")
    assert "Grundschutz (Punkte)" in csv


def test_sudoers_and_unknown(app, host):
    db = app.state.db
    hid, a = host
    r = rep("web01")
    r.pop("hardening")
    r["hardening"] = {}
    r["files"] = [{"path": "/etc/sudoers.d/ops", "sha256": "a" * 64, "size": 1, "mode": "0440", "owner": "root:root",
                   "content": "# Kommentar NOPASSWD: ALL\n%ops ALL=(ALL) NOPASSWD: ALL\n"}]
    a.post("/api/v1/agent/report", json=r)
    c = checks(db, hid)
    assert c["ssh_root"]["status"] == "na" and c["ntp"]["status"] == "na"                # unbekannt: fällt raus
    assert c["sudo_nopasswd"]["status"] == "partial" and "%ops" in c["sudo_nopasswd"]["detail"]


def test_agent_sshd_config_parsing(tmp_path, monkeypatch):
    main = tmp_path / "sshd_config"
    (tmp_path / "d").mkdir()
    (tmp_path / "d" / "10-hard.conf").write_text("PermitRootLogin no\nPasswordAuthentication no\n")
    main.write_text(f"Include {tmp_path}/d/*.conf\nPermitRootLogin yes\nX11Forwarding yes\n"
                    "Match User backup\n  PasswordAuthentication yes\n")
    conf = agent._sshd_from_files(str(main))
    assert conf == {"permitrootlogin": "no", "passwordauthentication": "no", "x11forwarding": "yes"}   # erster gewinnt


def test_ntp_grace_after_boot():
    """Direkt nach dem Start ist die Uhr oft noch nicht abgeglichen – erst nach einigen Minuten ein Fehler."""
    ctx = {"facts": {"hardening": {"ntp_synced": False}}, "host": {"uptime_seconds": 25}}
    assert baseline.c_ntp(ctx)[0] == baseline.NA
    ctx["host"]["uptime_seconds"] = 3600
    assert baseline.c_ntp(ctx)[0] == baseline.FAIL
    ctx["facts"]["hardening"]["ntp_synced"] = True
    assert baseline.c_ntp(ctx)[0] == baseline.PASS
