"""Betriebszustand: Speicherplatz, fehlgeschlagene Dienste, TLS-Zertifikate, Last/RAM."""

import shutil
import socket
import subprocess
import time

import pytest
from fastapi.testclient import TestClient

import syschecker_agent as agent
from conftest import enroll, make_report
from syschecker_server import health, notify

GiB = 1 << 30


def openssl(*args):
    if not shutil.which("openssl"):
        pytest.skip("openssl fehlt")
    subprocess.run(["openssl", *args], check=True, capture_output=True)


def make_cert(tmp_path, name, days, *extra):
    openssl("req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-days", str(days),
            "-subj", f"/O=Firma/CN={name}", "-keyout", str(tmp_path / f"{name}.key"),
            "-out", str(tmp_path / f"{name}.crt"), *extra)
    return tmp_path / f"{name}.crt"


# --------------------------------------------------------------------------
# Agent
# --------------------------------------------------------------------------

def test_agent_parses_certificates(tmp_path):
    leaf = make_cert(tmp_path, "web01.lan", 30, "-addext", "subjectAltName=DNS:web01.lan,DNS:www.lan,IP:10.0.0.5")
    c = agent.cert_from_file(str(leaf))
    assert c["subject"] == "web01.lan" and c["names"] == ["web01.lan", "www.lan", "10.0.0.5"]
    assert not c["ca"] and 29 <= (c["not_after"] - time.time()) / 86400 <= 30
    root = make_cert(tmp_path, "Firmen-CA", 3650, "-addext", "keyUsage=critical,keyCertSign,cRLSign")
    assert agent.cert_from_file(str(root))["ca"] is True                 # echte CA: wird nicht überwacht
    far = make_cert(tmp_path, "lang", 20000)                               # GeneralizedTime (nach 2050)
    assert time.gmtime(agent.cert_from_file(str(far))["not_after"]).tm_year > 2050
    (tmp_path / "kaputt.crt").write_text("-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n")
    assert agent.cert_from_file(str(tmp_path / "kaputt.crt")) is None
    certs = agent.get_certs({"cert_paths": str(tmp_path / "*.crt"), "cert_ports": ""}, {}, [])
    assert {c["subject"] for c in certs} == {"web01.lan", "lang"}


def test_agent_reads_certificate_from_local_port(tmp_path):
    leaf = make_cert(tmp_path, "port.lan", 5)
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    srv = subprocess.Popen(["openssl", "s_server", "-accept", str(port), "-cert", str(leaf), "-key",
                            str(tmp_path / "port.lan.key"), "-quiet"], stdout=subprocess.DEVNULL,
                           stderr=subprocess.DEVNULL)
    try:
        for _ in range(50):
            with socket.socket() as s:
                if s.connect_ex(("127.0.0.1", port)) == 0:
                    break
            time.sleep(0.1)
        state = {}
        listening = [{"proto": "tcp", "port": port, "address": "0.0.0.0", "process": "nginx"}]
        certs = agent.get_certs({"cert_ports": str(port), "cert_paths": ""}, state, listening)
        assert [(c["subject"], c["source"]) for c in certs] == [("port.lan", f"Port {port} (nginx)")]
        assert state["cert_cache"]["certs"] == certs
        assert agent.get_certs({"cert_ports": str(port)}, state, []) == certs   # aus dem Zwischenspeicher
    finally:
        srv.kill()


def test_agent_resources_and_inodes():
    res = agent.get_resources()
    assert res["cores"] >= 1 and res["mem_total_kb"] > 0 and len(res["load"]) == 3
    root = next(d for d in agent.get_disks() if d["mount"] == "/") if any(
        d["mount"] == "/" for d in agent.get_disks()) else None
    if root and "inodes_total" in root:
        assert root["inodes_total"] >= root["inodes_free"] >= 0


# --------------------------------------------------------------------------
# Server
# --------------------------------------------------------------------------

def report(name, disk_used=10, failed=(), certs=(), mem_avail_pct=50, load=0.1):
    rep = make_report(name)
    rep["disks"] = [{"device": "/dev/sda1", "mount": "/", "fstype": "ext4", "total": 100 * GiB,
                     "used": disk_used * GiB, "free": (100 - disk_used) * GiB,
                     "inodes_total": 1000, "inodes_free": 900},
                    {"device": "/dev/loop0", "mount": "/snap/core/1", "fstype": "ext4", "total": GiB,
                     "used": GiB, "free": 0}]
    rep["failed_units"] = list(failed)
    rep["certs"] = list(certs)
    rep["resources"] = {"load": [load, load, load], "cores": 2, "mem_total_kb": 1000000,
                        "mem_available_kb": mem_avail_pct * 10000, "swap_total_kb": 0, "swap_free_kb": 0}
    return rep


def cert(days, source="/etc/nginx/ssl/web.crt", serial="ab"):
    return {"subject": "web01.lan", "issuer": "R11", "names": ["web01.lan"], "serial": serial,
            "not_after": int(time.time() + days * 86400), "not_before": 0, "ca": False, "source": source}


def notes(db, *kinds_):
    q = "SELECT kind, title FROM notifications WHERE kind IN (%s) ORDER BY id" % ",".join("?" * len(kinds_))
    return [r["title"] for r in db.query(q, kinds_)]


EVENTS = ("disk_full", "unit_failed", "cert_expiring", "resources", "health_recovered")


@pytest.fixture
def sent(app):
    out = []
    db = app.state.db
    cfg = notify.load_config(db)
    cfg["slack"].update(enabled=True, webhook_url="https://example.invalid/hook")
    cfg["events"]["health_recovered"] = True
    notify.save_config(db, cfg)
    app.state.notifier.slack_transport = lambda url, text: out.append(text)
    return out


def agent_client(app, client, name):
    creds = enroll(client, name)
    a = TestClient(app)
    a.headers["Authorization"] = f"Bearer {creds['agent_token']}"
    return creds["host_id"], a


def kinds(db, hid):
    return {r["key"]: r["severity"] for r in db.query("SELECT key, severity FROM host_health WHERE host_id = ?",
                                                      (hid,))}


def test_disk_units_certs_notify_once(app, client, web, sent):
    db = app.state.db
    hid, a = agent_client(app, client, "web01")
    a.post("/api/v1/agent/report", json=report("web01"))
    assert kinds(db, hid) == {}
    rep = report("web01", disk_used=90, failed=["nginx.service"],
                 certs=[cert(10), cert(10, "Port 443 (nginx)"), cert(200, serial="cd")])
    a.post("/api/v1/agent/report", json=rep)
    assert kinds(db, hid) == {"disk:/": "warning", "unit:nginx.service": "critical", "cert:ab": "warning"}
    msg = db.one("SELECT message FROM host_health WHERE key = 'cert:ab'")["message"]
    assert "läuft in 9 Tagen ab" in msg and "Port 443 (nginx)" in msg   # Datei + Port = ein Problem
    host = db.get_host(hid)
    assert (host["health_crit"], host["health_warn"]) == (1, 2)
    a.post("/api/v1/agent/report", json=rep)                              # unverändert: nichts Neues
    titles = notes(db, *EVENTS)
    assert len(titles) == 3 and any("Systemplatte (/) zu 90 % voll" in t for t in titles)
    # die echte Stufe je Meldung (Platte 90 % = Warnung, obwohl „Platte voll“ sonst kritisch ist), kein „Warnung“-Text
    disk = db.one("SELECT severity, body FROM notifications WHERE kind = 'disk_full' ORDER BY id DESC LIMIT 1")
    assert disk == {"severity": "warning", "body": ""}
    assert db.one("SELECT severity FROM app_events WHERE kind = 'disk_full' ORDER BY id DESC LIMIT 1")["severity"] == "warning"
    app.state.notifier.deliver_pending()
    assert "Dienst nginx.service ist fehlgeschlagen" in sent[-1]
    # schlimmer: Platte 97 % -> erneut, diesmal kritisch
    rep = report("web01", disk_used=97, failed=["nginx.service"], certs=[cert(10)])
    a.post("/api/v1/agent/report", json=rep)
    assert len(notes(db, *EVENTS)) == 4 and "97 %" in notes(db, *EVENTS)[-1]
    assert db.one("SELECT severity FROM notifications WHERE kind = 'disk_full' ORDER BY id DESC LIMIT 1")["severity"] == "critical"
    # Dienst läuft wieder -> behoben
    a.post("/api/v1/agent/report", json=report("web01", disk_used=97, certs=[cert(10)]))
    assert "unit:nginx.service" not in kinds(db, hid) and "behoben" in notes(db, *EVENTS)[-1]
    # Anzeige
    page = web.get(f"/hosts/{hid}?tab=health").text
    assert "97 %" in page and "web01.lan" in page and 'Zustand <span class="tab-n crit">2</span>' in page
    assert "Systemplatte (/) zu 97 % voll" in web.get("/health").text
    assert "<b>9</b><small>Tage</small>" in web.get("/certs").text and "web01.lan" in web.get("/certs?q=web01").text
    dash = web.get("/").text
    assert "mit Warnungen" in dash and f'/hosts/{hid}?tab=health' in dash
    assert "Systemplatte (/) zu 97 % voll" in web.get(f"/hosts/{hid}").text                # auch in der Übersicht


def test_resources_need_to_persist(app, client, sent):
    db = app.state.db
    hid, a = agent_client(app, client, "db01")
    a.post("/api/v1/agent/report", json=report("db01", mem_avail_pct=5))
    assert kinds(db, hid) == {"mem": "warning"}
    assert notes(db, *EVENTS) == []                                        # kurze Spitze: noch keine Meldung
    db.execute("UPDATE host_health SET since = since - 16 * 60 WHERE host_id = ?", (hid,))
    a.post("/api/v1/agent/report", json=report("db01", mem_avail_pct=5))
    assert len(notes(db, *EVENTS)) == 1 and "Arbeitsspeicher zu 95 %" in notes(db, *EVENTS)[0]
    # Last ist standardmäßig aus
    a.post("/api/v1/agent/report", json=report("db01", load=50))
    assert "load" not in kinds(db, hid)


def test_ignore_and_thresholds(app, client, web, sent):
    db = app.state.db
    hid, a = agent_client(app, client, "app01")
    a.post("/api/v1/agent/report", json=report("app01", failed=["e2scrub_all.service"], disk_used=88))
    assert db.get_host(hid)["health_crit"] == 1
    web.post(f"/hosts/{hid}/health/ignore", data={"key": "unit:e2scrub_all.service", "ignored": "1"})
    assert db.get_host(hid)["health_crit"] == 0
    assert "ignoriert (admin)" in web.get(f"/hosts/{hid}?tab=health").text
    assert "e2scrub_all.service" not in web.get("/health").text
    assert "unit:e2scrub_all.service" in web.get("/settings/health").text
    # Grenzwerte: 90 % -> Platte nicht mehr auffällig, sofort neu bewertet
    r = web.post("/settings/health", data={"disk_warn": "90", "disk_crit": "80"}, follow_redirects=False)
    assert "err=" in r.headers["location"]
    web.post("/settings/health", data={"disk_warn": "90", "disk_crit": "98", "inode_warn": "85", "inode_crit": "95",
                                       "cert_warn": "21", "cert_crit": "7", "mem_warn": "90", "load_warn": "1.5",
                                       "sustain": "15", "units": "1", "ignore_units": "systemd-*",
                                       "ignore_mounts": "/snap/*"})
    assert health.config(db)["load_warn"] == 1.5
    assert "disk:/" not in kinds(db, hid)
    a.post("/api/v1/agent/report", json=report("app01", failed=["systemd-foo.service"]))
    assert kinds(db, hid) == {}
    # Rechte
    from test_users import login, make_user
    make_user(web, "vera", "viewer")
    v = login(app, "vera", "langes-passwort-1")
    assert v.post(f"/hosts/{hid}/health/ignore", data={"key": "x", "ignored": "1"}).status_code == 403
    assert v.get("/settings/health").status_code == 403
    assert v.get("/health").status_code == 200


def test_evaluate_edge_cases():
    cfg = dict(health.DEFAULTS)
    facts = {"disks": [{"mount": "/", "used": 0, "free": 0}, "kaputt"],
             "certs": [{"source": "x", "not_after": int(time.time() - 3 * 86400), "subject": "alt"}, {"source": "y"}],
             "resources": {"mem_total_kb": 0}}
    out = health.evaluate(facts, cfg)
    assert [(i["key"], i["severity"]) for i in out] == [("cert:x", "critical")]
    assert "seit 3 Tagen abgelaufen" in out[0]["message"] or "seit 4 Tagen abgelaufen" in out[0]["message"]


def test_disk_needs_percent_and_free_gb():
    gb = 1024 ** 3
    cfg = dict(health.DEFAULTS)

    def sev(total_gb, pct, **kw):
        c = dict(cfg, **kw)
        used = int(total_gb * gb * pct / 100)
        facts = {"disks": [{"mount": "/srv", "used_pct": pct, "used": used, "free": total_gb * gb - used,
                            "total": total_gb * gb}]}
        return [i["severity"] for i in health.evaluate(facts, c) if i["key"] == "disk:/srv"]

    assert sev(2000, 93) == []                        # 140 GB frei: kein Grund zur Sorge
    assert sev(2000, 99.6) == ["critical"]            # 8 GB frei
    assert sev(2000, 99) == ["warning"]               # 20 GB frei: unter 30, über 10
    assert sev(40, 88) == ["warning"]                 # kleine Platte: wie bisher
    assert sev(40, 96) == ["critical"]
    assert sev(2000, 93, disk_warn_free_gb=0, disk_crit_free_gb=0) == ["warning"]   # 0 = nur Prozent
