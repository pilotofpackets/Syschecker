"""Weiterleitung an Syslog (UDP/TCP/TLS), Splunk HEC und HTTP/JSON – gegen echte lokale Empfänger."""

import http.server
import json
import socket
import socketserver
import ssl
import threading
import time

import pytest

from ldap_server import make_ca
from syschecker_server import forward


@pytest.fixture(scope="module")
def certs(tmp_path_factory):
    import shutil
    if not shutil.which("openssl"):
        pytest.skip("openssl fehlt")
    d = tmp_path_factory.mktemp("fwd")
    make_ca(d)
    return d


def server_ctx(certs):
    ctx = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
    ctx.load_cert_chain(str(certs / "srv.crt"), str(certs / "srv.key"))
    return ctx


class Collector:
    """TCP- oder TLS-Empfänger, sammelt alle Bytes."""

    def __init__(self, ctx=None):
        self.data = b""
        self.sock = socket.socket()
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(5)
        self.port = self.sock.getsockname()[1]
        self.ctx = ctx
        threading.Thread(target=self.run, daemon=True).start()

    def run(self):
        while True:
            try:
                conn, _ = self.sock.accept()
            except OSError:
                return
            try:
                if self.ctx:
                    conn = self.ctx.wrap_socket(conn, server_side=True)
                while True:
                    chunk = conn.recv(65536)
                    if not chunk:
                        break
                    self.data += chunk
            except (OSError, ssl.SSLError):
                pass
            finally:
                conn.close()

    def wait(self, needle: bytes, timeout=5):
        end = time.time() + timeout
        while needle not in self.data and time.time() < end:
            time.sleep(0.05)
        return needle in self.data


def rec(action="login.failed", severity="warning", **kw):
    return {"ts": 1780000000, "type": "audit", "action": action, "severity": severity, "user": "anna",
            "message": "anna: login.failed", "detail": "10.0.0.15", **kw}


def cfg(**kw):
    return dict(forward.DEFAULTS, **kw)


def test_formats():
    line = forward.syslog_line(rec(), cfg(syslog_facility=13), "checker")
    assert line.startswith("<108>1 2026-05-28T") and " checker syschecker - login.failed - {" in line
    body = json.loads(line.split(" - ", 2)[2])
    assert body["user"] == "anna" and body["severity"] == "warning" and body["app"] == "syschecker"
    cef = forward.as_cef(rec(message="a|b=c\nd", detail="x=y"))
    assert cef.startswith("CEF:0|syschecker|syschecker|") and "|login.failed|a\\|b=c d|6|" in cef
    assert "msg=a|b\\=c\\nd" in cef and "cs1=x\\=y" in cef and "suser=anna" in cef and "rt=1780000000000" in cef
    assert forward._audit_severity("login.failed") == "warning" and forward._audit_severity("host.delete") == "notice"


def test_syslog_udp_tcp_tls(certs):
    # UDP
    u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    u.bind(("127.0.0.1", 0))
    u.settimeout(5)
    forward.send("syslog", cfg(syslog_host="127.0.0.1", syslog_port=u.getsockname()[1]), [rec()], "checker")
    assert b"login.failed" in u.recv(9000)
    u.close()
    # TCP, Zeilen
    t = Collector()
    forward.send("syslog", cfg(syslog_host="127.0.0.1", syslog_port=t.port, syslog_protocol="tcp"),
                 [rec(), rec(action="host.delete")], "checker")
    assert t.wait(b"host.delete") and t.data.count(b"\n") == 2
    # TLS mit Längenpräfix, Prüfung gegen eigene CA (Servername localhost)
    s = Collector(server_ctx(certs))
    c = cfg(syslog_host="localhost", syslog_port=s.port, syslog_protocol="tls", syslog_framing="octet",
            syslog_ca=(certs / "ca.crt").read_text(), syslog_format="cef")
    forward.send("syslog", c, [rec()], "checker")
    assert s.wait(b"CEF:0|syschecker")
    n, _, rest = s.data.partition(b" ")
    assert int(n) == len(rest)                                                   # RFC 6587 octet counting
    # ohne passende CA: abgelehnt
    with pytest.raises(forward.ForwardError, match="CERTIFICATE_VERIFY_FAILED"):
        forward.send("syslog", dict(c, syslog_ca=""), [rec()], "checker")
    # Fingerprint gepinnt: richtig -> ok, falsch -> abgelehnt
    fp = forward.peer_fingerprint("127.0.0.1", s.port)
    forward.send("syslog", dict(c, syslog_ca="", syslog_host="127.0.0.1", syslog_fingerprint=fp), [rec()], "x")
    with pytest.raises(forward.ForwardError, match="Fingerprint"):
        forward.send("syslog", dict(c, syslog_ca="", syslog_fingerprint="AA" * 32), [rec()], "x")
    with pytest.raises(forward.ForwardError, match="Syslog"):
        forward.send("syslog", cfg(syslog_host="127.0.0.1", syslog_port=1, syslog_protocol="tcp"), [rec()], "x")


class Hec(http.server.BaseHTTPRequestHandler):
    received: list = []
    status = 200

    def do_POST(self):
        body = self.rfile.read(int(self.headers["Content-Length"]))
        Hec.received.append((self.path, dict(self.headers), body))
        self.send_response(Hec.status)
        self.end_headers()
        self.wfile.write(b'{"text":"Success","code":0}' if Hec.status == 200 else b'{"text":"Invalid token","code":4}')

    def log_message(self, *a):
        pass


@pytest.fixture
def hec(certs):
    Hec.received, Hec.status = [], 200
    srv = socketserver.TCPServer(("127.0.0.1", 0), Hec)
    srv.socket = server_ctx(certs).wrap_socket(srv.socket, server_side=True)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield srv.server_address[1]
    srv.shutdown()


def test_splunk_and_http(certs, hec):
    ca = (certs / "ca.crt").read_text()
    c = cfg(splunk_url=f"https://localhost:{hec}", splunk_token="tok-1", splunk_index="infra", splunk_ca=ca,
            http_url=f"https://localhost:{hec}/ingest", http_header_name="X-Api-Key", http_header_value="k", http_ca=ca)
    forward.send("splunk", c, [rec(), rec(type="event", action="offline", host="web01")], "checker")
    path, headers, body = Hec.received[-1]
    assert path == "/services/collector/event" and headers["Authorization"] == "Splunk tok-1"
    events = [json.loads(line) for line in body.decode().splitlines()]
    assert events[0]["index"] == "infra" and events[0]["sourcetype"] == "syschecker" and events[0]["host"] == "checker"
    assert events[1]["host"] == "web01" and events[1]["event"]["action"] == "offline"
    forward.send("http", c, [rec()], "checker")
    path, headers, body = Hec.received[-1]
    assert path == "/ingest" and headers["X-Api-Key"] == "k" and json.loads(body)[0]["action"] == "login.failed"
    Hec.status = 403
    with pytest.raises(forward.ForwardError, match="403"):
        forward.send("splunk", c, [rec()], "checker")


def test_queue_audit_and_events(app, web, hec, certs):
    db = app.state.db
    db.audit("anna", "vorher", "")                                               # nichts eingeschaltet: nicht vorgemerkt
    assert db.one("SELECT COUNT(*) AS n FROM log_outbox")["n"] == 0
    r = web.post("/settings/log-forwarding", data={"splunk_enabled": "1", "splunk_url": f"https://localhost:{hec}",
                                            "splunk_token": "tok", "splunk_ca": (certs / "ca.crt").read_text(),
                                            "syslog_port": "514", "syslog_facility": "13"})
    assert "Gespeichert" in r.text, r.text[:500]
    assert "tok" not in web.get("/settings/log-forwarding/splunk").text.split("splunk_token")[1][:200]
    db.audit("anna", "login.failed", "10.0.0.15")
    app.state.notifier.emit("config_changed", "web01: /etc/sudoers geändert", "+x", {"id": "h1", "hostname": "web01"})
    app.state.notifier.emit("cron_added", "web01: neuer Cronjob", "", {"id": "h1", "hostname": "web01"})  # für Mail aus
    Hec.received = []
    assert forward.run_once(db, "checker") == {"splunk": 4}                     # inkl. Audit „forward.config“
    actions = [json.loads(line)["event"]["action"] for line in Hec.received[0][2].decode().splitlines()]
    assert actions == ["forward.config", "login.failed", "config_changed", "cron_added"]
    assert db.one("SELECT COUNT(*) AS n FROM log_outbox")["n"] == 0
    # Ziel fällt aus -> bleibt in der Warteschlange und wird nachgeholt
    Hec.status = 500
    db.audit("anna", "host.delete", "web01")
    assert forward.run_once(db, "checker") == {}
    assert db.one("SELECT COUNT(*) AS n FROM log_outbox")["n"] == 1
    page = web.get("/settings/log-forwarding").text
    assert "Fehler" in page
    assert "1 wartend" in web.get("/settings/log-forwarding/splunk").text
    Hec.status = 200
    assert forward.run_once(db, "checker") == {"splunk": 1}
    # Test-Knopf
    r = web.post("/settings/log-forwarding", data={"splunk_enabled": "1", "splunk_url": f"https://localhost:{hec}",
                                            "splunk_ca": (certs / "ca.crt").read_text(), "syslog_port": "514",
                                            "syslog_facility": "13", "action": "test_splunk"})
    assert "Testnachricht verschickt" in r.text
    # neu eingeschaltetes Ziel bekommt keine Altlasten, abgeschaltet -> Warteschlange leer
    db.audit("anna", "x", "")
    web.post("/settings/log-forwarding", data={"syslog_port": "514", "syslog_facility": "13"})
    forward.run_once(db, "checker")
    assert db.one("SELECT COUNT(*) AS n FROM log_outbox")["n"] == 0


def test_validation(app, web):
    for data, msg in [({"syslog_enabled": "1", "syslog_port": "514", "syslog_facility": "13"}, "Server angeben"),
                      ({"splunk_enabled": "1", "splunk_url": "http://splunk", "syslog_port": "514",
                        "syslog_facility": "13"}, "https://"),
                      ({"splunk_enabled": "1", "splunk_url": "https://splunk", "syslog_port": "514",
                        "syslog_facility": "13"}, "Token"),
                      ({"syslog_fingerprint": "zz", "syslog_port": "514", "syslog_facility": "13"}, "Fingerprint"),
                      ({"syslog_port": "514", "syslog_facility": "99"}, "Facility")]:
        assert msg in web.post("/settings/log-forwarding", data=data).text


def test_target_pages_save_one_target_only(app, web):
    page = web.get("/settings/log-forwarding").text
    assert 'href="/settings/log-forwarding/syslog"' in page and 'href="/settings/log-forwarding/http"' in page
    assert '"type": "audit"' not in page                                      # Beispiel steht beim SIEM-Ziel
    assert '"type": "audit"' in web.get("/settings/log-forwarding/http").text
    r = web.post("/settings/log-forwarding/syslog", data={"syslog_enabled": "1", "syslog_host": "syslog.firma.lan",
                                                          "syslog_port": "514", "syslog_protocol": "udp",
                                                          "syslog_format": "json", "syslog_facility": "13",
                                                          "syslog_framing": "lf", "action": "save"},
                 follow_redirects=False)
    assert r.headers["location"].startswith("/settings/log-forwarding/syslog?msg=")
    web.post("/settings/log-forwarding/http", data={"http_enabled": "1", "http_url": "https://siem.firma.lan/in",
                                                    "action": "save"})
    cfg = forward.config(app.state.db)
    assert cfg["syslog_enabled"] and cfg["syslog_host"] == "syslog.firma.lan" and cfg["http_enabled"]
    web.post("/settings/log-forwarding/http", data={"http_url": "https://siem.firma.lan/in", "action": "save"})
    cfg = forward.config(app.state.db)
    assert not cfg["http_enabled"] and cfg["syslog_enabled"]                  # nur das eigene Ziel ändert sich
    assert web.get("/settings/log-forwarding/gibtsnicht").status_code == 404
