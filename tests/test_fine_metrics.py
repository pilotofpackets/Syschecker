"""Minutenwerte: Agent misst alle 10 s, liefert je Minute Mittel und Spitze; Server speichert, zeigt (6 h) und räumt auf."""

import os
import sys
import time

from fastapi.testclient import TestClient

from conftest import enroll, make_report
from syschecker_server import trends

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "agent"))
import syschecker_agent as agent  # noqa: E402


def test_sampler_minutes_average_and_peak():
    s = agent.MetricSampler(10)
    base = 1_800_000_000 // 60 * 60
    for i, cpu in enumerate([10, 90, 20, 20, 10, 30]):           # eine Minute, kurze Spitze 90 %
        s.sample(base + i * 10, {"cpu": cpu, "mem": 40 + i, "load": 0.5})
    s.sample(base + 60, {"cpu": 5, "mem": 50, "load": 0.1})       # neue Minute schließt die erste ab
    done = s.take()
    assert done == [{"ts": base, "cpu": 30.0, "cpu_max": 90, "mem": 42.5, "mem_max": 45, "load": 0.5}]
    s.ack(done)
    assert s.take() == [] or s.take()[0]["ts"] == base + 60      # laufende Minute erst, wenn sie vorbei ist
    # Puffer: höchstens 24 h, Wiederherstellen nach Neustart
    s2 = agent.MetricSampler(10)
    s2.restore([{"ts": base - 60 * i, "cpu": 1} for i in range(2000)] + ["kaputt", {"ts": 0}])
    assert len(s2.take()) == agent.MetricSampler.KEEP
    # echte Messung aus /proc (Linux): CPU erst ab der zweiten
    s3 = agent.MetricSampler(10)
    first = s3.read()
    assert "cpu" not in first and 0 <= first["mem"] <= 100
    time.sleep(0.3)
    assert 0 <= s3.read()["cpu"] <= 100


def test_report_carries_minutes_and_acks(monkeypatch, tmp_path):
    sent = []

    class FakeClient:
        def __init__(self, cfg, state):
            pass

        def urls(self):
            return ["https://sc.lan"]

        def request(self, method, path, body=None):
            sent.append(body)
            if len(sent) == 1:
                raise OSError("Server weg")
            return {}

    monkeypatch.setattr(agent, "Client", FakeClient)
    monkeypatch.setattr(agent, "METRICS", agent.MetricSampler(10))
    agent.METRICS.restore([{"ts": 60, "cpu": 5, "cpu_max": 9}, {"ts": 120, "cpu": 7, "cpu_max": 7}])
    cfg = {"state_file": str(tmp_path / "state.json")}
    try:
        agent.report(cfg, {}, inventory={"hostname": "x"})
    except OSError:
        pass
    assert len(agent.METRICS.take()) == 2                          # nicht angekommen: bleibt im Puffer
    agent.report(cfg, {}, inventory={"hostname": "x"})
    assert [m["ts"] for m in sent[-1]["metrics"]] == [60, 120] and agent.METRICS.take() == []


def test_server_ingest_series_and_retention(app, client, web):
    db = app.state.db
    creds = enroll(client, "web01")
    a = TestClient(app)
    a.headers["Authorization"] = f"Bearer {creds['agent_token']}"
    hid = creds["host_id"]
    now = int(time.time()) // 60 * 60
    minutes = [{"ts": now - 60 * i, "cpu": 20.0, "cpu_max": 95.0 if i == 3 else 25.0, "mem": 50.0, "mem_max": 52.0,
                "load": 0.3} for i in range(1, 11)]
    bad = [{"ts": now - 30 * 3600, "cpu": 1}, {"ts": now + 3600, "cpu": 1}, {"ts": "x"}, {"ts": now - 60 * 20},
           {"ts": now - 60 * 21, "cpu": 900, "mem": -5}]
    rep = make_report("web01")
    rep["metrics"] = minutes + bad
    assert a.post("/api/v1/agent/report", json=rep).status_code == 200
    rows = db.query("SELECT ts, cpu, cpu_max, mem FROM metric_samples WHERE subject = ? AND cpu_max IS NOT NULL "
                    "ORDER BY ts", (hid,))
    assert len(rows) == 11                                         # 10 + der geklemmte (900 % -> 100 %)
    assert rows[0]["cpu"] == 100 and rows[0]["mem"] == 0
    # 6 Stunden in Minuten-Abschnitten, Spitze sichtbar
    s = trends.series(db, hid, "6h")
    assert s["bucket"] == 60 and max(p["cpu_max"] or 0 for p in s["points"]) == 100
    assert any(p["cpu_max"] == 95 and p["cpu"] == 20 for p in s["points"])
    assert trends.series(db, hid, "1d")["summary"]["cpu"]["max"] == 100
    r = web.get(f"/hosts/{hid}/trends.json?range=6h")
    assert r.status_code == 200 and r.json()["range"] == "6h"
    assert "6 Stunden" in web.get(f"/hosts/{hid}?tab=perf").text
    # Stundenwerte behalten die Spitze aus den Minutenwerten
    db.execute("DELETE FROM metric_samples WHERE subject = ? AND cpu = 100", (hid,))
    trends.rollup(db, now + 7200)
    assert max(r["cpu_max"] for r in db.query("SELECT cpu_max FROM metric_hourly WHERE subject = ?", (hid,))) == 95
    # nach 2 Tagen: Minutenwerte weg, 5-Minuten-Werte bleiben
    db.execute("INSERT INTO metric_samples(subject, ts, cpu, mem) VALUES(?, ?, 30, 40)", (hid, now - 150))
    # 5-Minuten-Messung auf derselben Sekunde wie eine Minute: beide bleiben erhalten
    db.execute("UPDATE hosts SET ping_ms = 1.5, ping_checked_at = ? WHERE id = ?", (now - 60, hid))
    trends.sample(db, now - 60)
    both = db.one("SELECT cpu, cpu_max, ping, up FROM metric_samples WHERE subject = ? AND ts = ?", (hid, now - 60))
    assert both["cpu_max"] == 25 and both["ping"] == 1.5 and both["up"] == 1
    trends.prune(db, now + 3 * 86400)
    left = db.query("SELECT cpu_max FROM metric_samples WHERE subject = ?", (hid,))
    assert left and all(r["cpu_max"] is None for r in left)


MAC_AGENT = os.path.join(os.path.dirname(__file__), "..", "agent", "syschecker-agent-macos.js")
NODE = __import__("shutil").which("node")


@__import__("pytest").mark.skipif(not NODE, reason="node nicht installiert")
def test_mac_agent_minutes(tmp_path):
    import json
    import subprocess
    script = """
const a = require(%s);
const calls = [];
let t = 1800000000 - 1800000000 %% 60;
a.setSys({ sh(c) { calls.push(c);
    if (c.includes('hw.ncpu')) return { code: 0, out: '4' };
    if (c.includes('hw.memsize')) return { code: 0, out: String(8 * 1024 * 1024 * 1024) };
    if (c.includes('ps -A')) return { code: 0, out: ' 50.0\\n 30.5\\n 0.0\\n' };
    if (c.includes('vm_stat')) return { code: 0, out: 'page size of 4096 bytes\\nPages free: 524288.' };
    if (c.includes('vm.loadavg')) return { code: 0, out: '{ 2.00 1.00 0.50 }' };
    if (c.includes('pmset')) return { code: 0, out: "Now drawing from 'AC Power'" };
    return { code: 0, out: '' }; },
  now() { return t * 1000; }, read() { return ''; }, write() {} }, {});
const out = { sum: a.parseCpuSum(' 250\\n 250\\n', 4), capped: a.parseCpuSum('900', 2) };
a.measureLoad(); t += 10; a.measureLoad();            // 2. Messung zu früh: übersprungen
t += 25; a.measureLoad();
t += 60; out.minutes = a.metricTake();
a.metricAck(out.minutes); out.after = a.metricTake();
out.psCalls = calls.filter(c => c.includes('ps -A')).length;
process.stdout.write(JSON.stringify(out));
""" % json.dumps(os.path.abspath(MAC_AGENT))
    (tmp_path / "m.js").write_text(script)
    r = subprocess.run([NODE, str(tmp_path / "m.js")], capture_output=True, text=True, timeout=60)
    assert r.returncode == 0, r.stderr
    out = json.loads(r.stdout)
    assert out["sum"] == 100 and out["capped"] == 100 and out["psCalls"] == 2
    m = out["minutes"][0]
    assert m["cpu"] == 20.13 and m["cpu_max"] == 20.13 and m["mem"] == 75 and m["load"] == 0.5
    assert out["after"] == []
