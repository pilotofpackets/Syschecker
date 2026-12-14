import json
import socketserver
import threading
import time
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest
from fastapi.testclient import TestClient

from conftest import enroll, make_report
from syschecker_server import notify


# -- Mini-SMTP-Server (gerade genug Protokoll für smtplib) ---------------------

class SMTPHandler(socketserver.StreamRequestHandler):
    def handle(self):
        self.wfile.write(b"220 fake ESMTP\r\n")
        mail = {"rcpt": [], "data": ""}
        while True:
            line = self.rfile.readline().decode().strip()
            if not line:
                return
            cmd = line.split(" ", 1)[0].upper()
            if cmd in ("EHLO", "HELO"):
                self.wfile.write(b"250-fake\r\n250 OK\r\n")
            elif cmd == "MAIL":
                self.wfile.write(b"250 OK\r\n")
            elif cmd == "RCPT":
                mail["rcpt"].append(line.split(":", 1)[1].strip(" <>"))
                self.wfile.write(b"250 OK\r\n")
            elif cmd == "DATA":
                self.wfile.write(b"354 go\r\n")
                data = []
                while True:
                    d = self.rfile.readline().decode()
                    if d.strip() == ".":
                        break
                    data.append(d)
                mail["data"] = "".join(data)
                self.server.mails.append(dict(mail))
                self.wfile.write(b"250 queued\r\n")
            elif cmd == "QUIT":
                self.wfile.write(b"221 bye\r\n")
                return
            else:
                self.wfile.write(b"250 OK\r\n")


class SlackHandler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_POST(self):
        body = self.rfile.read(int(self.headers["Content-Length"]))
        self.server.posts.append(json.loads(body))
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b"ok")


@pytest.fixture
def channels(app):
    smtp = socketserver.ThreadingTCPServer(("127.0.0.1", 0), SMTPHandler)
    smtp.daemon_threads = True
    smtp.mails = []
    slack = HTTPServer(("127.0.0.1", 0), SlackHandler)
    slack.posts = []
    for srv in (smtp, slack):
        threading.Thread(target=srv.serve_forever, daemon=True).start()
    db = app.state.db
    cfg = notify.load_config(db)
    cfg["email"].update(enabled=True, host="127.0.0.1", port=smtp.server_address[1], security="none",
                        sender="syschecker@test", recipients=["ops@test"])
    cfg["slack"].update(enabled=True, webhook_url=f"http://127.0.0.1:{slack.server_address[1]}/hook")
    cfg["events"]["reboot"] = True
    cfg["events"]["container_update"] = True
    cfg["public_url"] = "http://checker.test"
    notify.save_config(db, cfg)
    yield smtp, slack
    smtp.shutdown()
    slack.shutdown()


def agent(app, token):
    c = TestClient(app)
    c.headers["Authorization"] = f"Bearer {token}"
    return c


def test_events_are_bundled_and_delivered(app, client, channels):
    smtp, slack = channels
    creds = enroll(client, "web01")                     # new_host
    a = agent(app, creds["agent_token"])
    a.post("/api/v1/agent/report", json=make_report(updates=[]))
    a.post("/api/v1/agent/report", json=make_report(reboot=True))   # security + reboot
    n = app.state.notifier.deliver_pending()
    assert n == 3
    assert len(smtp.mails) == 1 and len(slack.posts) == 1          # gebündelt
    mail = smtp.mails[0]
    assert mail["rcpt"] == ["ops@test"]
    assert "3 Meldungen" in mail["data"] and "u. a." not in mail["data"] and "openssl" in mail["data"]
    assert "http://checker.test/hosts/" in mail["data"]
    assert "Neustart erforderlich" in slack.posts[0]["text"]
    assert app.state.notifier.deliver_pending() == 0                # nichts doppelt


def test_job_failure_and_disabled_events(app, client, api, channels):
    smtp, slack = channels
    creds = enroll(client, "web01")
    cfg = notify.load_config(app.state.db)
    cfg["events"]["new_host"] = False
    notify.save_config(app.state.db, cfg)
    app.state.notifier.deliver_pending()
    smtp.mails.clear()
    a = agent(app, creds["agent_token"])
    job_id = api.post(f"/api/v1/hosts/{creds['host_id']}/jobs", json={"type": "update_cache"}).json()["job_id"]
    a.get("/api/v1/agent/jobs")
    a.post(f"/api/v1/agent/jobs/{job_id}", json={"status": "failed", "exit_code": 100, "output": "E: kaputt"})
    enroll(client, "web02")                              # new_host deaktiviert -> keine Nachricht
    app.state.notifier.deliver_pending()
    assert len(smtp.mails) == 1
    assert "Job #%d" % job_id in smtp.mails[0]["data"] and "E: kaputt" in smtp.mails[0]["data"]
    assert "web02" not in smtp.mails[0]["data"]


def test_offline_and_online_detection(app, client, channels):
    smtp, _ = channels
    creds = enroll(client, "web01")
    agent(app, creds["agent_token"]).post("/api/v1/agent/report", json=make_report())
    db = app.state.db
    db.execute("UPDATE hosts SET last_seen = ? WHERE id = ?", (int(time.time()) - 7200, creds["host_id"]))
    app.state.notifier.run_once()
    app.state.notifier.run_once()                        # nicht doppelt melden
    agent(app, creds["agent_token"]).get("/api/v1/agent/jobs")   # meldet sich wieder
    app.state.notifier.run_once()
    texts = "".join(m["data"].split("text/html")[0] for m in smtp.mails)     # nur die Textfassung (HTML kommt dazu)
    assert texts.count("kein Lebenszeichen per HTTPS") == 1 and "wieder erreichbar" in texts


def test_failed_delivery_is_retried_then_marked_failed(app, client):
    db = app.state.db
    cfg = notify.load_config(db)
    cfg["slack"].update(enabled=True, webhook_url="http://127.0.0.1:9/nirgendwo")
    notify.save_config(db, cfg)
    enroll(client, "web01")
    for _ in range(notify.MAX_ATTEMPTS):
        app.state.notifier.deliver_pending()
    row = db.one("SELECT status, attempts, last_error FROM notifications")
    assert row["status"] == "failed" and row["attempts"] == notify.MAX_ATTEMPTS and "Slack" in row["last_error"]


def test_nothing_queued_without_channels(app, client):
    enroll(client, "web01")
    assert app.state.db.one("SELECT COUNT(*) AS n FROM notifications")["n"] == 0


def test_settings_page(app, web, channels):
    smtp, slack = channels
    assert web.get("/settings/notifications").status_code == 200
    r = web.post("/settings/notifications/slack/test", follow_redirects=False)
    assert "msg=" in r.headers["location"] and slack.posts
    r = web.post("/settings/notifications/email/test", follow_redirects=False)
    assert "msg=" in r.headers["location"] and smtp.mails
    r = web.post("/settings/notifications", data={"email_enabled": "1", "smtp_host": "mail.example.com", "smtp_port": "465",
                                    "smtp_security": "ssl", "recipients": "a@x.de, b@x.de",
                                    "slack_webhook": "http://unsicher", "event_security": "1"},
                 follow_redirects=False)
    assert "err=" in r.headers["location"]            # Slack nur https
    web.post("/settings/notifications", data={"email_enabled": "1", "smtp_host": "mail.example.com", "smtp_port": "465",
                                "smtp_security": "ssl", "recipients": "a@x.de, b@x.de", "event_security": "1"})
    cfg = notify.load_config(app.state.db)
    assert cfg["email"]["recipients"] == ["a@x.de", "b@x.de"] and cfg["email"]["port"] == 465
    assert cfg["events"]["security"] and not cfg["events"]["offline"]
    assert cfg["slack"]["webhook_url"].startswith("http://127.0.0.1")   # leer gelassen = unverändert


def test_events_per_channel(app, web, channels):
    smtp, slack = channels
    web.post("/settings/notifications", data={"email_enabled": "1", "smtp_host": "127.0.0.1", "smtp_port": str(smtp.server_address[1]),
                                "smtp_security": "none", "recipients": "ops@test", "slack_enabled": "1",
                                "ev_email_offline": "1", "ev_slack_new_host": "1"})
    cfg = notify.load_config(app.state.db)
    assert cfg["email"]["events"]["offline"] and not cfg["email"]["events"]["new_host"]
    assert cfg["slack"]["events"]["new_host"] and not cfg["slack"]["events"]["offline"]
    page = web.get("/settings/notification-events").text
    assert 'name="ev_email_offline" value="1" checked' in page and 'name="ev_slack_offline" value="1" checked' not in page
    n = app.state.notifier
    assert n.emit("offline", "h1: offline") and n.emit("new_host", "neu: h2")
    assert not n.emit("reboot", "h1: Neustart")                       # in keinem Kanal gewählt
    n.deliver_pending()
    assert len(smtp.mails) == 1 and "offline" in str(smtp.mails[0])
    assert len(slack.posts) == 1 and "neu: h2" in str(slack.posts[0])
