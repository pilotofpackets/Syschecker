"""Weitere Benachrichtigungskanäle: Microsoft Teams, Matrix, Telegram, ntfy, Webhook – aus, bis eingerichtet."""

import base64
import hashlib
import hmac
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from syschecker_server import notify


@pytest.fixture
def receiver():
    """Lokaler HTTP-Empfänger, merkt sich jede Anfrage."""
    got = []

    class H(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def _any(self):
            body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
            got.append({"method": self.command, "path": self.path, "headers": dict(self.headers), "body": body})
            self.send_response(200)
            self.send_header("Content-Length", "2")
            self.end_headers()
            self.wfile.write(b"{}")
        do_POST = do_PUT = _any

    srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_address[1]}", got
    srv.shutdown()


ITEMS = [{"kind": "offline", "severity": "critical", "title": "web01: offline", "body": "kein Lebenszeichen",
          "host_id": "h1", "hostname": "web01", "ts": 1}]


def test_message_formats(receiver):
    url, got = receiver
    notify.send_teams({"webhook_url": url + "/teams"}, "[syschecker] web01: offline", "Zeile 1\nZeile 2", ITEMS)
    card = json.loads(got[-1]["body"])
    assert card["attachments"][0]["contentType"] == "application/vnd.microsoft.card.adaptive"
    assert card["attachments"][0]["content"]["body"][0]["text"] == "[syschecker] web01: offline"
    notify.send_matrix({"homeserver": url, "room_id": "!abc:example.org", "access_token": "tok"}, "S", "B", ITEMS)
    m = got[-1]
    assert m["method"] == "PUT" and m["path"].startswith("/_matrix/client/v3/rooms/%21abc%3Aexample.org/send/"
                                                           "m.room.message/syschecker-")
    assert m["headers"]["Authorization"] == "Bearer tok" and json.loads(m["body"])["body"] == "S\nB"
    notify.send_telegram({"bot_token": "123:ABC", "chat_id": "-100", "api_url": url}, "S", "B", ITEMS)
    assert got[-1]["path"] == "/bot123:ABC/sendMessage"
    assert json.loads(got[-1]["body"]) == {"chat_id": "-100", "text": "S\nB", "disable_web_page_preview": True}
    notify.send_ntfy({"server": url, "topic": "syschecker-x1", "token": "tk_1"}, "Übersicht: offline", "B", ITEMS)
    n = got[-1]
    assert n["path"] == "/syschecker-x1" and n["headers"]["Priority"] == "5" and n["body"] == b"B"
    assert n["headers"]["Authorization"] == "Bearer tk_1"
    assert base64.b64decode(n["headers"]["Title"][10:-2]).decode() == "Übersicht: offline"
    notify.send_webhook({"url": url + "/hook", "secret": "geheim"}, "S", "B", ITEMS)
    w = got[-1]
    sig = "sha256=" + hmac.new(b"geheim", w["body"], hashlib.sha256).hexdigest()
    assert w["headers"]["X-Syschecker-Signature"] == sig
    payload = json.loads(w["body"])
    assert payload["severity"] == "critical" and payload["events"][0]["hostname"] == "web01"


def test_disabled_until_configured(app, api):
    cfg = api.get("/api/v1/settings/notify").json()
    for ch in ("teams", "matrix", "telegram", "ntfy", "webhook"):
        assert cfg[ch]["enabled"] is False and cfg[ch]["configured"] is False and cfg[ch]["active"] is False
    assert cfg["channels"]["ntfy"] == "ntfy"
    # ohne irgendeinen aktiven Kanal wird nichts gesammelt
    assert app.state.notifier.emit("offline", "web01: offline") is False
    r = api.put("/api/v1/settings/notify", json={"ntfy": {"enabled": True, "topic": "abc"}})
    assert r.status_code == 400 and "erst einschalten" in r.json()["detail"] and "Server" in r.json()["detail"]
    r = api.put("/api/v1/settings/notify", json={"matrix": {"homeserver": "ftp://x", "room_id": "!a:b",
                                                            "access_token": "t"}})
    assert r.status_code == 400
    assert api.post("/api/v1/settings/notify/test/teams").status_code == 502       # nicht eingerichtet
    assert api.post("/api/v1/settings/notify/test/fax").status_code == 404


def test_configure_mask_and_deliver(app, api):
    r = api.put("/api/v1/settings/notify", json={
        "ntfy": {"enabled": True, "server": "https://ntfy.example.org", "topic": "syschecker-ops", "token": "tk_geheim",
                 "events": {"offline": True, "security": False}},
        "telegram": {"enabled": True, "bot_token": "123:GEHEIM", "chat_id": "-1001"},
        "webhook": {"url": "https://alarm.example.org/in"}})
    assert r.status_code == 200, r.text
    cfg = r.json()
    assert cfg["ntfy"]["active"] and cfg["ntfy"]["token_set"] and "token" not in cfg["ntfy"]
    assert cfg["telegram"]["bot_token_set"] and "GEHEIM" not in r.text and "tk_geheim" not in r.text
    assert cfg["webhook"]["configured"] and not cfg["webhook"]["active"]          # eingerichtet, aber aus
    assert cfg["telegram"]["events"]["offline"] is True                           # Voreinstellung
    # Teiländerung ohne Geheimnis lässt es stehen
    api.put("/api/v1/settings/notify", json={"telegram": {"chat_id": "-1002"}})
    stored = notify.load_config(app.state.db)
    assert stored["telegram"]["bot_token"] == "123:GEHEIM" and stored["telegram"]["chat_id"] == "-1002"
    sent = []
    n = app.state.notifier
    for ch in ("teams", "matrix", "telegram", "ntfy", "webhook"):
        n.transports[ch] = (lambda c: lambda conf, s, b, items: sent.append((c, s, [i["kind"] for i in items])))(ch)
    assert n.emit("offline", "web01: offline", "weg") is True
    assert n.emit("security", "web01: 3 Sicherheitsupdates") is True
    n.deliver_pending()
    assert sorted(c for c, *_ in sent) == ["ntfy", "telegram"]
    assert [k for c, s, k in sent if c == "ntfy"] == [["offline"]]               # eigene Auswahl
    assert [k for c, s, k in sent if c == "telegram"] == [["offline", "security"]]
    assert app.state.db.one("SELECT COUNT(*) AS n FROM notifications WHERE status = 'sent'")["n"] == 2
    # Fehler eines Kanals: nur dieser wird wiederholt
    sent.clear()

    def broken(conf, s, b, items):
        raise RuntimeError("Telegram nicht erreichbar")
    n.transports["telegram"] = broken
    n.emit("offline", "db01: offline")
    n.deliver_pending()
    row = app.state.db.one("SELECT * FROM notifications ORDER BY id DESC LIMIT 1")
    assert row["status"] == "pending" and "Telegram: Telegram nicht erreichbar" in row["last_error"]
    assert [c for c, *_ in sent] == ["ntfy"]
    n.transports["telegram"] = lambda conf, s, b, items: sent.append(("telegram", s, []))
    n.deliver_pending()
    assert [c for c, *_ in sent] == ["ntfy", "telegram"]                          # ntfy nicht doppelt
    # Test-Knopf
    sent.clear()
    assert api.post("/api/v1/settings/notify/test/ntfy").status_code == 200
    assert sent and sent[0][1] == "[syschecker] Testnachricht"


def test_web_form(app, web):
    page = web.get("/settings/notifications").text
    assert "Microsoft Teams" in page and "nicht eingerichtet" in page and 'href="/settings/notifications/teams"' in page
    assert "@BotFather" in web.get("/settings/notifications/telegram").text
    r = web.post("/settings/notifications", data={"teams_enabled": "1"})
    assert "lässt sich erst einschalten" in r.text
    r = web.post("/settings/notifications", data={"teams_enabled": "1", "teams_webhook_url": "https://x.logic.azure.com/wf",
                                    "ev_teams_offline": "1"})
    assert "Gespeichert" in r.text
    cfg = notify.load_config(app.state.db)
    assert cfg["teams"]["enabled"] and cfg["teams"]["events"]["offline"] and not cfg["teams"]["events"]["security"]
    page = web.get("/settings/notifications/teams").text
    assert "https://x.logic.azure.com/wf" not in page and "Testnachricht senden" in page
    # Speichern ohne URL lässt sie stehen
    web.post("/settings/notifications", data={"teams_enabled": "1", "ev_teams_offline": "1"})
    assert notify.load_config(app.state.db)["teams"]["webhook_url"] == "https://x.logic.azure.com/wf"
    r = web.post("/settings/notifications/matrix/test")
    assert "nicht eingerichtet" in r.text


def test_service_pages_save_one_service_only(app, web):
    db = app.state.db
    page = web.get("/settings/notifications").text
    assert 'class="service-grid"' in page and 'href="/notifications"' in page
    assert "Test-E-Mail senden" not in page and "-Test senden" not in page          # Test nur noch je Dienst
    # E-Mail einrichten (Empfänger per „+“-Zeilen), Ereignisse als Chips
    r = web.post("/settings/notifications/email", data={"enabled": "1", "smtp_host": "mail.firma.lan",
                                                         "smtp_port": "587", "smtp_security": "starttls",
                                                         "recipients": ["ops@firma.lan", "noc@firma.lan", ""],
                                                         "ev_offline": "1", "ev_security": "1"},
                 follow_redirects=False)
    assert r.headers["location"].startswith("/settings/notifications/email?msg=")
    cfg = notify.load_config(db)
    assert cfg["email"]["enabled"] and cfg["email"]["recipients"] == ["ops@firma.lan", "noc@firma.lan"]
    assert cfg["email"]["events"]["offline"] and not cfg["email"]["events"]["reboot"]
    # Teams speichern lässt E-Mail unberührt
    web.post("/settings/notifications/teams", data={"enabled": "1", "webhook_url": "https://x.logic.azure.com/wf",
                                                    "ev_offline": "1"})
    cfg = notify.load_config(db)
    assert cfg["teams"]["enabled"] and cfg["email"]["enabled"] and cfg["email"]["host"] == "mail.firma.lan"
    page = web.get("/settings/notifications/email").text
    assert 'value="noc@firma.lan"' in page and "+ Empfänger hinzufügen" in page and 'name="ev_offline" value="1" checked' in page
    assert 'formaction="/settings/notifications/email/test"' in page
    # Ereignisse je Dienst (Übersicht) und Team-Routing
    web.post("/settings/notification-events", data={"ev_email_reboot": "1", "ev_teams_offline": "1"})
    cfg = notify.load_config(db)
    assert cfg["email"]["events"]["reboot"] and not cfg["email"]["events"]["offline"] and cfg["teams"]["enabled"]
    web.post("/settings/notifications-routing", data={"route_mode": "team"})
    assert notify.load_config(db)["route_mode"] == "team" and notify.load_config(db)["email"]["enabled"]
    # Versandprotokoll auf eigener Seite
    app.state.notifier.emit("offline", "web01: offline")
    log = web.get("/notifications").text
    assert "Versandprotokoll" in log and "web01: offline" in log
    assert "web01: offline" not in web.get("/notifications?status=sent").text
    # alte Adressen gibt es nicht mehr
    assert web.get("/settings").status_code == 404 and web.get("/settings/forward").status_code == 404
    assert web.get("/settings/notifications/gibtsnicht").status_code == 404
