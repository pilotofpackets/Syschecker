"""Prometheus-Metriken: /api/v1/metrics nur mit API-Token, Text-Format, Summen und Reihen je Host."""

import re

from fastapi.testclient import TestClient

from conftest import enroll, make_report
from test_clients import win11


def parse(text):
    """{(name, frozenset(labels)): wert} – prüft nebenbei, dass jede Zeile gültiges Text-Format ist."""
    out, typed = {}, set()
    line_re = re.compile(r'^([a-zA-Z_:][a-zA-Z0-9_:]*)(\{(.*)\})? (-?[0-9.e+]+|NaN)$')
    for line in text.splitlines():
        if line.startswith("# TYPE "):
            typed.add(line.split()[2])
            continue
        if line.startswith("#") or not line:
            continue
        m = line_re.match(line)
        assert m, line
        assert m.group(1) in typed, line                                   # TYPE steht vor der ersten Reihe
        labels = frozenset(re.findall(r'(\w+)="((?:[^"\\]|\\.)*)"', m.group(3) or ""))
        out[(m.group(1), labels)] = float(m.group(4))
    return out


def val(m, name, **labels):
    want = set(labels.items())
    hits = [v for (n, lab), v in m.items() if n == name and want <= set(lab)]
    assert len(hits) == 1, (name, labels, hits)
    return hits[0]


def test_metrics(app, client, api):
    db = app.state.db
    assert TestClient(app).get("/api/v1/metrics").status_code == 401               # ohne Token
    for name, rep in (("web01", make_report("web01")), ("pc-0815", win11("pc-0815"))):
        creds = enroll(client, name)
        a = TestClient(app)
        a.headers["Authorization"] = f"Bearer {creds['agent_token']}"
        a.post("/api/v1/agent/report", json=rep)
    db.execute("INSERT INTO jobs(host_id, type, status, created_at, finished_at) "
               "SELECT id, 'upgrade', 'failed', 1, strftime('%s','now') FROM hosts WHERE hostname = 'web01'")
    db.execute("INSERT INTO discovered_devices(mac, ip, hostname, sources, first_seen, last_seen) "
               "VALUES('aa:bb:cc:00:00:01', '10.20.0.5', 'drucker', 'kea:dhcp1', 1, 1)")
    r = api.get("/api/v1/metrics")
    assert r.status_code == 200 and r.headers["content-type"].startswith("text/plain; version=0.0.4")
    m = parse(r.text)
    from syschecker_server import __version__
    assert val(m, "syschecker_info", version=__version__) == 1
    assert val(m, "syschecker_hosts", role="server", os="linux", status="online") == 1
    assert val(m, "syschecker_hosts", role="client", os="windows", status="online") == 1
    assert val(m, "syschecker_jobs", status="failed") == 1 and val(m, "syschecker_jobs_failed_24h") == 1
    assert val(m, "syschecker_discovered_unmanaged") == 1
    assert val(m, "syschecker_host_up", host="web01") == 1
    assert val(m, "syschecker_host_up", host="pc-0815") == 1
    assert val(m, "syschecker_host_info", host="pc-0815", role="client", os_family="windows") == 1
    sec = val(m, "syschecker_hosts_security_updates", role="server")
    assert sec == (1 if db.one("SELECT security_count FROM hosts WHERE hostname = 'web01'")["security_count"] else 0)
    assert val(m, "syschecker_db_size_bytes") > 0
    assert val(m, "syschecker_backup_last_timestamp_seconds") == 0
    # ohne Reihen je Host
    small = parse(api.get("/api/v1/metrics?hosts=0").text)
    assert not any(n.startswith(("syschecker_host_", "syschecker_container_")) for n, _ in small)
    # Hostnamen mit Sonderzeichen werden maskiert
    db.execute("UPDATE hosts SET hostname = ? WHERE hostname = 'web01'", ('a"b\\c',))
    assert 'host="a\\"b\\\\c"' in api.get("/api/v1/metrics").text
