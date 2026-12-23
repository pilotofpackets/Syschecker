import time

from fastapi.testclient import TestClient

from conftest import enroll, make_report
from syschecker_server import api, pinger


def test_offline_reasons():
    now = 1_000_000
    base = {"last_report": 1, "last_seen": now - 5}
    assert api.offline_reasons(base, 30, now) == []
    assert "HTTPS" in api.offline_reasons(dict(base, last_seen=now - 45), 30, now)[0]
    # ICMP gesperrt (nie geantwortet) -> zählt nicht
    assert api.offline_reasons(dict(base, ping_ok_at=None, ping_checked_at=now), 30, now) == []
    # Ping fiel aus, Agent meldet sich noch
    r = api.offline_reasons(dict(base, ping_ok_at=now - 60, ping_checked_at=now), 30, now)
    assert len(r) == 1 and "Ping" in r[0]
    assert api.host_status(dict(base, ping_ok_at=now - 60, ping_checked_at=now), 30) == "offline"


def test_heartbeat_interval_and_status(app, client, api):
    creds = enroll(client, "web01")
    a = TestClient(app)
    a.headers["Authorization"] = f"Bearer {creds['agent_token']}"
    resp = a.post("/api/v1/agent/report", json=make_report()).json()
    assert resp["report_interval"] == 300 and resp["heartbeat_interval"] == 10
    jobs = a.get("/api/v1/agent/jobs").json()
    assert jobs["heartbeat_interval"] == 10
    assert api.get("/api/v1/hosts").json()[0]["status"] == "online"
    app.state.db.execute("UPDATE hosts SET last_seen = ?", (int(time.time()) - 40,))
    h = api.get("/api/v1/hosts").json()[0]
    assert h["status"] == "offline" and "HTTPS" in h["offline_reasons"][0]
    a.get("/api/v1/agent/jobs")                                    # Lebenszeichen
    assert api.get("/api/v1/hosts").json()[0]["status"] == "online"


def test_pinger_updates_hosts(app, client):
    creds = enroll(client, "web01")
    a = TestClient(app)
    a.headers["Authorization"] = f"Bearer {creds['agent_token']}"
    r = make_report()
    r["network"] = [{"iface": "lo", "address": "127.0.0.1", "family": "inet"}]
    a.post("/api/v1/agent/report", json=r)
    p = pinger.Pinger(app.state.db)
    if not p.method:
        return   # keine ICMP-Möglichkeit in dieser Umgebung
    assert p.run_once() == 1
    row = app.state.db.one("SELECT ping_ms, ping_ok_at FROM hosts")
    assert row["ping_ok_at"] and row["ping_ms"] is not None and row["ping_ms"] < 1000      # Obergrenze = Wartezeit
    app.state.db.execute("UPDATE hosts SET primary_ip = '10.255.255.1'")
    p.run_once()
    row = app.state.db.one("SELECT ping_ms, ping_checked_at FROM hosts")
    assert row["ping_ms"] is None and row["ping_checked_at"]


def test_single_lost_packet_is_not_unreachable(monkeypatch):
    answers = [None, 0.4]
    monkeypatch.setattr(pinger, "ping", lambda *a, **k: answers.pop(0))
    assert pinger.reach("10.0.0.5", "ping") == 0.4 and not answers
    answers[:] = [0.0, 5]                                          # 0,0 ms ist eine Antwort
    assert pinger.reach("10.0.0.5", "ping") == 0.0 and answers == [5]
    answers[:] = [None, None]
    assert pinger.reach("10.0.0.5", "ping") is None


def test_ping_with_many_open_files():
    """Mehr als 1024 offene Dateien/Verbindungen (viele Agents): früher bekam dann keine Maschine mehr eine Antwort."""
    import resource
    method = pinger.detect_method()
    if not method or resource.getrlimit(resource.RLIMIT_NOFILE)[0] < 1500:
        return
    keep = [open("/dev/null") for _ in range(1100)]
    try:
        assert pinger.reach("127.0.0.1", method) is not None
    finally:
        for f in keep:
            f.close()
