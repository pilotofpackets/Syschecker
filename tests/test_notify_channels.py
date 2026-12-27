"""Weitere Benachrichtigungskanäle: Microsoft Teams, Matrix, Telegram, ntfy, Webhook – aus, bis eingerichtet."""

import base64
import hashlib
import hmac
import json
import re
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
    content = card["attachments"][0]["content"]
    texts = [b.get("text") for b in content["body"]]
    assert texts[:2] == ["syschecker", "KRITISCH: web01"] and content["body"][1]["color"] == "Attention"
    assert content["body"][2]["style"] == "attention" and content["body"][2]["items"][0]["text"] == "offline"
    notify.send_teams({"webhook_url": url + "/teams"}, "Testnachricht", "Zeile 1", [])     # ohne Meldungen: Text
    assert json.loads(got[-1]["body"])["attachments"][0]["content"]["body"][0]["text"] == "Testnachricht"
    notify.send_matrix({"homeserver": url, "room_id": "!abc:example.org", "access_token": "tok"}, "S", "B", ITEMS)
    m = got[-1]
    assert m["method"] == "PUT" and m["path"].startswith("/_matrix/client/v3/rooms/%21abc%3Aexample.org/send/"
                                                           "m.room.message/syschecker-")
    mx = json.loads(m["body"])
    assert m["headers"]["Authorization"] == "Bearer tok" and mx["format"] == "org.matrix.custom.html"
    assert mx["body"].startswith("🔴 KRITISCH: web01\noffline\nkein Lebenszeichen")
    assert mx["formatted_body"].startswith("🔴 <b>KRITISCH: web01</b><br>offline<br><i>kein Lebenszeichen</i>")
    notify.send_matrix({"homeserver": url, "room_id": "!abc:example.org", "access_token": "tok"}, "S", "B", [])
    assert json.loads(got[-1]["body"]) == {"msgtype": "m.text", "body": "S\nB"}                    # Testnachricht
    notify.send_telegram({"bot_token": "123:ABC", "chat_id": "-100", "api_url": url}, "S", "B", ITEMS)
    assert got[-1]["path"] == "/bot123:ABC/sendMessage"
    tg = json.loads(got[-1]["body"])
    assert tg["parse_mode"] == "HTML" and tg["text"].startswith("🔴 <b>KRITISCH: web01</b>\noffline\n<i>kein Lebenszeichen</i>")
    notify.send_telegram({"bot_token": "123:ABC", "chat_id": "-100", "api_url": url}, "S", "B", [])   # Testnachricht
    assert json.loads(got[-1]["body"]) == {"chat_id": "-100", "text": "S\nB", "disable_web_page_preview": True}
    notify.send_ntfy({"server": url, "topic": "syschecker-x1", "token": "tk_1"}, "Übersicht: offline", "B", ITEMS)
    n = got[-1]
    msg = json.loads(n["body"])
    assert n["path"] == "/" and n["headers"]["Authorization"] == "Bearer tk_1"
    assert msg["topic"] == "syschecker-x1" and msg["priority"] == 5 and msg["tags"] == ["rotating_light"]
    assert msg["title"] == "KRITISCH: web01" and msg["message"] == "offline\nkein Lebenszeichen\n" + msg["message"].split("\n")[-1]
    notify.send_ntfy({"server": url, "topic": "syschecker-x1"}, "Übersicht: offline", "B", [])         # Testnachricht
    n = got[-1]
    assert n["path"] == "/syschecker-x1" and n["headers"]["Priority"] == "3" and n["body"] == b"B"
    assert base64.b64decode(n["headers"]["Title"][10:-2]).decode() == "Übersicht: offline"
    notify.send_webhook({"url": url + "/hook", "secret": "geheim"}, "S", "B", ITEMS)
    w = got[-1]
    sig = "sha256=" + hmac.new(b"geheim", w["body"], hashlib.sha256).hexdigest()
    assert w["headers"]["X-Syschecker-Signature"] == sig
    payload = json.loads(w["body"])
    assert payload["severity"] == "critical" and payload["events"][0]["hostname"] == "web01"
    assert payload["title"] == "KRITISCH: web01" and payload["subject"] == "[syschecker] KRITISCH: web01 – offline"
    assert payload["text"].startswith("KRITISCH: web01\n\noffline\nkein Lebenszeichen")
    ev = payload["events"][0]
    assert (ev["level"], ev["host"], ev["what"], ev["details"]) == ("KRITISCH", "web01", "offline", "kein Lebenszeichen")
    assert ev["time"] == "1970-01-01T00:00:01Z" and ev["link"] == "" and ev["title"] == "web01: offline"
    notify.send_webhook({"url": url + "/hook"}, "Testnachricht", "B", [])
    assert json.loads(got[-1]["body"])["subject"] == "Testnachricht" and "X-Syschecker-Signature" not in got[-1]["headers"]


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


@pytest.fixture
def sms_gateway():
    """Nachbau verschiedener SMS-Gateways: JSON-API (Fehler im Format {"error": {...}}), Router mit GET und
    Text-Antwort („OK“/„ERROR: …“), Formular-Gateway."""
    got = []

    class H(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def _reply(self, status, data, ctype="application/json"):
            self.send_response(status)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self):
            got.append({"method": "GET", "path": self.path, "headers": dict(self.headers), "body": b""})
            self._reply(200, b"ERROR: no credit" if "number=%2B490000" in self.path else b"OK", "text/plain")

        def do_POST(self):
            raw = self.rfile.read(int(self.headers.get("Content-Length") or 0))
            got.append({"method": "POST", "path": self.path, "headers": dict(self.headers), "body": raw})
            if b"+490000" in raw:
                self._reply(422, json.dumps({"error": {"code": "validation_failed", "message": "Eingabe ungültig.",
                                                       "fields": {"to": "Vorwahl nicht freigegeben"}}}).encode())
            else:
                self._reply(202, b'{"data": [{"id": 1, "status": "queued"}]}')

    srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_address[1]}", got
    srv.shutdown()


def test_sms_gateway_any_http(sms_gateway, app, api, web):
    url, got = sms_gateway
    subj, body = "🔴 [syschecker] web01: offline", "kein Lebenszeichen seit 10 min\n\nhttps://x/hosts/h1"
    # JSON-Gateway mit Anmelde-Header (z. B. eigener Dienst, auch mit Empfängergruppe)
    conf = {"url": url + "/api/v1/sms", "header": "Authorization: Bearer {key}", "key": "tik_abc",
            "body": '{"to": "{to}", "text": "{text}", "truncate": true}', "recipients": "+49 151 1234567, Bereitschaft"}
    notify.send_sms(conf, subj, body, ITEMS)
    first, second = got[-2], got[-1]
    assert first["path"] == "/api/v1/sms" and first["headers"]["Authorization"] == "Bearer tik_abc"
    sent = json.loads(first["body"])
    assert sent["to"] == "+491511234567" and sent["truncate"] is True and json.loads(second["body"])["to"] == "Bereitschaft"
    assert sent["text"] == "[syschecker] KRITISCH: web01\noffline\nkein Lebenszeichen"   # Stufe, Maschine, was – kein Link
    key = first["headers"]["Idempotency-Key"]
    notify.send_sms(conf, subj, body, ITEMS)
    assert got[-2]["headers"]["Idempotency-Key"] == key and second["headers"]["Idempotency-Key"] != key
    # ohne Inhalt-Vorlage: JSON {to, text}
    notify.send_sms({"url": url + "/plain", "recipients": "+4915100"}, "S", "B", [])
    assert json.loads(got[-1]["body"]) == {"to": "+4915100", "text": "S\nB"}
    # Router mit GET (Teltonika): Platzhalter in der Adresse URL-kodiert, Text-Antwort „OK“
    notify.send_sms({"url": url + "/cgi-bin/sms_send?username=admin&password={key}&number={to}&text={text}",
                     "method": "GET", "key": "p&w", "recipients": "+49151"}, "Ä & B", "", [])
    assert got[-1]["method"] == "GET" and "password=p%26w&number=%2B49151&text=%C3%84%20%26%20B" in got[-1]["path"]
    with pytest.raises(RuntimeError, match="ERROR: no credit"):
        notify.send_sms({"url": url + "/cgi-bin/sms_send?number={to}&text={text}", "method": "GET",
                         "recipients": "+490000"}, "S", "B", ITEMS)
    # Formular-Gateway
    notify.send_sms({"url": url + "/form", "body": "to={to}&message={text}&apikey={key}", "key": "k1",
                     "recipients": "+49151"}, "S", "B & C", [])
    assert got[-1]["headers"]["Content-Type"] == "application/x-www-form-urlencoded"
    assert got[-1]["body"] == b"to=%2B49151&message=S%0AB%20%26%20C&apikey=k1"
    # Fehler des Gateways lesbar, die übrigen Empfänger bekommen die SMS trotzdem
    n = len(got)
    with pytest.raises(RuntimeError, match="\\+490000: HTTP 422: Eingabe ungültig. \\(to: Vorwahl nicht freigegeben\\)"):
        notify.send_sms(dict(conf, recipients="+490000, +49151"), "S", "B", ITEMS)
    assert len(got) == n + 2
    assert len(notify.sms_text("x", "y" * 1000)) == notify.SMS_MAX

    with pytest.raises(ValueError, match="weder Nummer noch Gruppenname"):
        notify.sms_recipients("Bereitschaft; <script>")
    # Einstellungen: nur Kritisches als Voreinstellung, Empfänger vereinheitlicht, Schlüssel nie zurückgegeben
    ev = notify.channel_events(notify.load_config(app.state.db), "sms")
    assert ev["offline"] is True and ev["online"] is False and ev["update_report"] is False
    r = api.put("/api/v1/settings/notify", json={"sms": {"enabled": True, "url": url + "/api/v1/sms", "key": "tik_abc",
                                                        "header": "Authorization: Bearer {key}",
                                                        "recipients": "+49 151 1234567;Bereitschaft"}})
    assert r.status_code == 200, r.text
    cfg = api.get("/api/v1/settings/notify").json()
    assert cfg["sms"]["active"] is True and cfg["sms"]["key_set"] is True and cfg["channels"]["sms"] == "SMS-Gateway"
    assert cfg["sms"]["recipients"] == "+491511234567, Bereitschaft" and "tik_abc" not in json.dumps(cfg)
    r = api.put("/api/v1/settings/notify", json={"sms": {"url": url + "/send?api_key=geheim123&to={to}",
                                                        "recipients": "+49151"}})
    assert r.status_code == 400 and "{key}" in r.json()["detail"]               # Schlüssel nicht in die Adresse
    page = web.get("/settings/notifications/sms").text
    assert "Teltonika" in page and 'name="recipients"' in page and "SMS-Gateway" in page


def test_sms_says_what_happened():
    """Mehrere Meldungen: kein „u. a.“, sondern was passiert ist und wo – gleiche Meldungen in einer Zeile."""
    items = [{"kind": "offline", "severity": "critical", "hostname": h, "title": f"{h}: offline",
              "body": "kein Lebenszeichen per HTTPS seit 31 s", "host_id": h} for h in ("lxproxy01", "lxapi", "lxws01")]
    items.append({"kind": "container_problem", "severity": "critical", "hostname": "lxweb", "host_id": "w",
                  "title": "lxweb: Container app – gestoppt (Exit 1)", "body": "Image: app"})
    items.append({"kind": "online", "severity": "ok", "hostname": "lxold", "title": "lxold: wieder erreichbar"})
    text = notify.sms_compose(items)
    assert text == ("[syschecker] 5 Meldungen\nKRITISCH offline: lxproxy01, lxapi, lxws01\nKRITISCH lxweb: Container app - "
                    "gestoppt (Exit 1)\nOK lxold: wieder erreichbar")
    assert "u. a." not in text and "http" not in text
    assert notify.Notifier.format(items, "https://x")[0].startswith("[syschecker] KRITISCH: 5 Meldungen: offline: lxproxy01")
    many = [dict(items[3], hostname=f"h{n}", title=f"h{n}: Container c{n} – gestoppt") for n in range(40)]
    text = notify.sms_compose(many)
    assert len(text) <= notify.SMS_MAX and text.splitlines()[-1].startswith("... und ") and "h0: Container c0" in text
    assert notify.sms_compose(items, lambda x: notify.i18n.t(x, "en")).startswith("[syschecker] 5 notifications")


def test_sms_level_first_and_plain_characters():
    """Eine Meldung: Stufe und Maschine vorn, darunter die Meldung – keine Stufe als Anhängsel, nur SMS-Standardzeichen
    (sonst passen statt 160 nur 70 Zeichen in eine SMS)."""
    item = {"kind": "disk_full", "severity": "warning", "hostname": "mbp", "host_id": "h",
            "title": "mbp: Systemplatte (/) ist bei gleichem Wachstum in etwa 13 Tagen voll (geschätzt 11 bis 25 Tage)",
            "body": ""}
    assert notify.sms_compose([item]) == ("[syschecker] Warnung: mbp\nSystemplatte (/) ist bei gleichem Wachstum in etwa "
                                          "13 Tagen voll (geschätzt 11 bis 25 Tage)")
    text = notify.sms_compose([dict(item, title="mbp: Dienst „web“ – gestoppt …", severity="critical")])
    assert text == '[syschecker] KRITISCH: mbp\nDienst "web" - gestoppt ...'
    en = notify.sms_compose([item], lambda x: notify.i18n.t(x, "en"))
    assert en.startswith("[syschecker] Warning: mbp\n") and "(estimated 11 to 25 days)" in en


def test_email_level_first_text_and_html():
    """E-Mail wie die SMS: Stufe und Maschine vorn, darunter die Meldung; mehrere nach Dringlichkeit gruppiert.
    Text- und HTML-Fassung, das HTML ohne Inhalte aus dem Netz und mit maskierten Texten."""
    disk = {"kind": "disk_full", "severity": "warning", "hostname": "mbp", "host_id": "h1", "ts": 1_700_000_000,
            "title": "mbp: Systemplatte (/) ist bei gleichem Wachstum in etwa 13 Tagen voll (geschätzt 11 bis 25 Tage)",
            "body": ""}
    subject, text, html = notify.email_compose([disk], "https://sc.example/")
    assert subject == ("[syschecker] Warnung: mbp – Systemplatte (/) ist bei gleichem Wachstum in etwa 13 Tagen voll "
                       "(geschätzt 11 bis 25 Tage)")
    assert text.startswith("Warnung: mbp\n\nSystemplatte (/) ist") and "Maschine: https://sc.example/hosts/h1" in text
    assert "Warnung\n" not in text.split("\n\n", 1)[1]                      # Stufe nicht noch einmal als Anhängsel
    assert "Warnung: mbp" in html and 'href="https://sc.example/hosts/h1"' in html
    assert not re.search(r'(src|href)="(?!https://sc\.example)', html)    # nichts von fremden Adressen
    off = [{"kind": "offline", "severity": "critical", "hostname": h, "host_id": h, "ts": 1_700_000_000,
            "title": f"{h}: offline", "body": "kein <Lebenszeichen>"} for h in ("web01", "db02")]
    ok = {"kind": "online", "severity": "ok", "hostname": "old", "title": "old: wieder erreichbar"}
    subject, text, html = notify.email_compose([ok, disk] + off, "")
    assert subject.startswith("[syschecker] KRITISCH: 4 Meldungen: offline: web01, db02")
    assert text.index("KRITISCH (2)") < text.index("WARNUNG (1)") < text.index("OK (1)")
    assert "  web01: offline\n    kein <Lebenszeichen>" in text and "/hosts/" not in text   # ohne Adresse kein Link
    assert "kein &lt;Lebenszeichen&gt;" in html and "<Lebenszeichen>" not in html
    en = notify.email_compose([disk], "", lambda x: notify.i18n.t(x, "en"))
    assert en[0].startswith("[syschecker] Warning: mbp – System disk (/) will be full")


def test_email_is_sent_with_html_alternative(app):
    """Die Zustellung schickt Text und HTML; send_email hängt das HTML als Alternative an."""
    db = app.state.db
    cfg = notify.load_config(db)
    cfg["email"].update(enabled=True, host="smtp.invalid", recipients=["ops@example.org"])
    cfg["events"]["offline"] = True
    notify.save_config(db, cfg)
    mails = []
    app.state.notifier.email_transport = lambda conf, rcpts, subject, body, **kw: mails.append((subject, body, kw))
    app.state.notifier.emit("offline", "web01: offline", "kein Lebenszeichen", {"id": "h1", "hostname": "web01"})
    app.state.notifier.deliver_pending()
    subject, body, kw = mails[-1]
    assert subject == "[syschecker] KRITISCH: web01 – offline" and body.startswith("KRITISCH: web01\n\noffline")
    assert "<!doctype html>" in kw["html"]
    sent = {}

    class FakeSMTP:
        def __init__(self, *a, **k): pass
        def starttls(self, **k): pass
        def login(self, *a): pass
        def send_message(self, msg): sent["msg"] = msg
        def quit(self): pass
    import smtplib
    orig = smtplib.SMTP
    smtplib.SMTP = FakeSMTP
    try:
        notify.send_email({"host": "x", "security": "none"}, ["a@example.org"], "S", "Text", html="<p>Hallo</p>")
    finally:
        smtplib.SMTP = orig
    msg = sent["msg"]
    assert msg.get_content_type() == "multipart/alternative"
    assert [p.get_content_type() for p in msg.iter_parts()] == ["text/plain", "text/html"]


def test_slack_and_teams_like_the_email():
    """Slack und Teams wie die E-Mail: Stufe und Maschine zuerst, mehrere nach Dringlichkeit gruppiert, Link zur
    Maschine; Slack-Text maskiert, Teams-Karte mit Farbe der Stufe und Knopf."""
    disk = {"kind": "disk_full", "severity": "warning", "hostname": "mbp", "host_id": "h1", "ts": 1_700_000_000,
            "title": "mbp: Systemplatte (/) ist in etwa 13 Tagen voll", "body": ""}
    off = [{"kind": "offline", "severity": "critical", "hostname": h, "host_id": h, "ts": 1_700_000_000,
            "title": f"{h}: offline", "body": "kein <Lebenszeichen> & Co"} for h in ("web01", "db02")]
    text = notify.slack_compose([disk], "https://sc.example")
    assert text.splitlines()[:2] == ["🟠 *Warnung: mbp*", "Systemplatte (/) ist in etwa 13 Tagen voll"]
    assert "<https://sc.example/hosts/h1|Maschine öffnen>" in text
    text = notify.slack_compose([disk] + off, "https://sc.example")
    assert text.startswith("🔴 *KRITISCH: 3 Meldungen*") and text.index("*KRITISCH (2)*") < text.index("*WARNUNG (1)*")
    assert "🔴 *web01*: offline" in text and "_kein &lt;Lebenszeichen&gt; &amp; Co_" in text
    card = notify.teams_card([disk], "https://sc.example")
    assert card["body"][1]["text"] == "Warnung: mbp" and card["body"][1]["color"] == "Warning"
    assert card["actions"] == [{"type": "Action.OpenUrl", "title": "Maschine öffnen", "url": "https://sc.example/hosts/h1"}]
    card = notify.teams_card([disk] + off, "https://sc.example")
    heads = [b["text"] for b in card["body"] if b["type"] == "TextBlock"]
    assert heads[1:] == ["KRITISCH: 3 Meldungen", "KRITISCH (2)", "WARNUNG (1)"]
    boxes = [b for b in card["body"] if b["type"] == "Container"]
    assert [b["style"] for b in boxes] == ["attention", "attention", "warning"]
    assert "[Maschine öffnen](https://sc.example/hosts/web01)" in boxes[0]["items"][-1]["text"]
    assert card["actions"][0]["url"] == "https://sc.example"
    en = notify.teams_card([disk], "", lambda x: notify.i18n.t(x, "en"))
    assert en["body"][1]["text"] == "Warning: mbp" and "actions" not in en


def test_delivery_slack_and_teams_use_the_new_layout(app):
    db = app.state.db
    cfg = notify.load_config(db)
    cfg["public_url"] = "https://sc.example"
    cfg["slack"].update(enabled=True, webhook_url="https://hooks.example/x")
    cfg["teams"].update(enabled=True, webhook_url="https://teams.example/x")
    cfg["events"]["offline"] = True
    notify.save_config(db, cfg)
    slacks, teams = [], []
    n = app.state.notifier
    n.slack_transport = lambda url, text: slacks.append(text)
    n.transports["teams"] = lambda conf, subject, body, items: teams.append(notify.teams_card(
        items, tr=lambda x: notify.i18n.t(x, items[0].get("lang"))))
    n.emit("offline", "web01: offline", "kein Lebenszeichen", {"id": "h1", "hostname": "web01"})
    n.deliver_pending()
    assert slacks[-1].startswith("🔴 *KRITISCH: web01*\noffline\n_kein Lebenszeichen_")
    assert "<https://sc.example/hosts/h1|Maschine öffnen>" in slacks[-1]
    assert teams[-1]["body"][1]["text"] == "KRITISCH: web01"
    assert teams[-1]["actions"][0]["url"] == "https://sc.example/hosts/h1"


def test_telegram_and_ntfy_like_the_email():
    """Telegram (HTML) und ntfy (JSON) wie die E-Mail: Stufe und Maschine zuerst, gruppiert, Link zur Maschine.
    Lehnt Telegram die Formatierung ab, geht dieselbe Nachricht als Text."""
    disk = {"kind": "disk_full", "severity": "warning", "hostname": "mbp", "host_id": "h1", "ts": 1_700_000_000,
            "title": "mbp: Systemplatte (/) ist in etwa 13 Tagen voll", "body": "", "link": "https://sc.example/hosts/h1"}
    off = [{"kind": "offline", "severity": "critical", "hostname": h, "host_id": h, "ts": 1_700_000_000,
            "title": f"{h}: offline", "body": "kein <Lebenszeichen>", "link": f"https://sc.example/hosts/{h}"}
           for h in ("web01", "db02")]
    html, plain = notify.telegram_compose([disk])
    assert html.splitlines()[0] == "🟠 <b>Warnung: mbp</b>" and '<a href="https://sc.example/hosts/h1">Maschine öffnen</a>' in html
    assert plain.splitlines()[0] == "🟠 Warnung: mbp" and "https://sc.example/hosts/h1" in plain
    html, plain = notify.telegram_compose([disk] + off)
    assert html.index("<b>KRITISCH (2)</b>") < html.index("<b>WARNUNG (1)</b>")
    assert "<i>kein &lt;Lebenszeichen&gt;</i>" in html and "kein <Lebenszeichen>" in plain
    msg = notify.ntfy_compose([disk])
    assert msg["title"] == "Warnung: mbp" and msg["message"].startswith("Systemplatte (/) ist in etwa 13 Tagen voll")
    assert msg["click"] == "https://sc.example/hosts/h1" and msg["actions"][0]["label"] == "Maschine öffnen"
    msg = notify.ntfy_compose([disk] + off)
    assert msg["title"] == "KRITISCH: 3 Meldungen" and msg["click"] == "https://sc.example"
    assert msg["message"].startswith("KRITISCH (2)\n• web01: offline – kein <Lebenszeichen>")
    assert notify.ntfy_compose([disk], tr=lambda x: notify.i18n.t(x, "en"))["title"] == "Warning: mbp"
    # Telegram lehnt HTML ab (400) -> Text
    got = []

    class H(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_POST(self):
            body = json.loads(self.rfile.read(int(self.headers.get("Content-Length") or 0)))
            got.append(body)
            status = 400 if "parse_mode" in body else 200
            self.send_response(status)
            self.send_header("Content-Length", "2")
            self.end_headers()
            self.wfile.write(b"{}")
    srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        notify.send_telegram({"bot_token": "1:A", "chat_id": "-1", "api_url": f"http://127.0.0.1:{srv.server_address[1]}"},
                             "S", "B", [disk])
    finally:
        srv.shutdown()
    assert len(got) == 2 and got[0]["parse_mode"] == "HTML" and "parse_mode" not in got[1]
    assert got[1]["text"].startswith("🟠 Warnung: mbp\nSystemplatte")


def test_matrix_and_webhook_like_the_email():
    """Matrix wie Telegram (HTML mit <br> und Text), Webhook mit Betreff und Text wie die E-Mail plus Felder je
    Ereignis; Sprache und Link kommen von der Zustellung mit."""
    disk = {"kind": "disk_full", "severity": "warning", "hostname": "mbp", "host_id": "h1", "ts": 1_700_000_000,
            "title": "mbp: Systemplatte (/) ist in etwa 13 Tagen voll", "body": "", "link": "https://sc.example/hosts/h1"}
    off = [{"kind": "offline", "severity": "critical", "hostname": h, "host_id": h, "ts": 1_700_000_000,
            "title": f"{h}: offline", "body": "kein <Lebenszeichen>", "link": f"https://sc.example/hosts/{h}"}
           for h in ("web01", "db02")]
    mx = notify.matrix_compose([disk])
    assert mx["formatted_body"].startswith("🟠 <b>Warnung: mbp</b><br>Systemplatte")
    assert '<a href="https://sc.example/hosts/h1">Maschine öffnen</a>' in mx["formatted_body"]
    assert "\n" not in mx["formatted_body"] and mx["body"].endswith("https://sc.example/hosts/h1")
    mx = notify.matrix_compose([disk] + off)
    h = mx["formatted_body"]
    assert h.index("<b>KRITISCH (2)</b>") < h.index("<b>WARNUNG (1)</b>")
    assert "&nbsp;&nbsp;&nbsp;&nbsp;<i>kein &lt;Lebenszeichen&gt;</i>" in h and "kein <Lebenszeichen>" in mx["body"]
    p = notify.webhook_payload([disk] + off, "https://sc.example")
    assert p["title"] == "KRITISCH: 3 Meldungen" and p["severity"] == "critical" and p["subject"].startswith("[syschecker] KRITISCH: 3 Meldungen")
    assert p["text"].index("KRITISCH (2)") < p["text"].index("WARNUNG (1)") and "https://sc.example" in p["text"]
    assert [e["host"] for e in p["events"]] == ["mbp", "web01", "db02"]
    assert p["events"][0]["time"] == "2023-11-14T22:13:20Z" and p["events"][0]["level"] == "Warnung"
    assert p["events"][1]["link"] == "https://sc.example/hosts/web01"
    en = notify.webhook_payload([disk], tr=lambda x: notify.i18n.t(x, "en"))
    assert en["title"] == "Warning: mbp" and en["events"][0]["level"] == "Warning"


def test_delivery_matrix_and_webhook_use_the_new_layout(app, receiver):
    url, got = receiver
    db = app.state.db
    cfg = notify.load_config(db)
    cfg["public_url"] = "https://sc.example"
    cfg["matrix"].update(enabled=True, homeserver=url, room_id="!r:example.org", access_token="tok")
    cfg["webhook"].update(enabled=True, url=url + "/hook")
    cfg["events"]["offline"] = True
    notify.save_config(db, cfg)
    app.state.notifier.emit("offline", "web01: offline", "kein Lebenszeichen", {"id": "h1", "hostname": "web01"})
    app.state.notifier.deliver_pending()
    mx = json.loads(next(g for g in got if g["path"].startswith("/_matrix/"))["body"])
    assert mx["formatted_body"].startswith("🔴 <b>KRITISCH: web01</b><br>offline<br><i>kein Lebenszeichen</i>")
    assert '<a href="https://sc.example/hosts/h1">Maschine öffnen</a>' in mx["formatted_body"]
    hook = json.loads(next(g for g in got if g["path"] == "/hook")["body"])
    assert hook["title"] == "KRITISCH: web01" and hook["events"][0]["link"] == "https://sc.example/hosts/h1"
    assert "syschecker · https://sc.example" in hook["text"] and "lang" not in hook["events"][0]


def test_events_for_servers_and_clients_separately(app, client, web, api):
    """Platte voll nur bei Servern melden: Clients bleiben still, alles andere wie bisher."""
    from conftest import enroll
    db, n = app.state.db, app.state.notifier
    ids = {}
    for name in ("web01", "laptop7"):
        ids[name] = enroll(client, name)["host_id"]
    db.execute("UPDATE hosts SET role = 'client' WHERE id = ?", (ids["laptop7"],))
    host = lambda name: {"id": ids[name], "hostname": name}         # wie von vielen Stellen: ohne Rolle
    page = web.get("/settings/notifications/slack").text
    assert 'name="evc_disk_full" value="1" checked' in page and 'name="evc_offline"' not in page
    web.post("/settings/notifications/slack", data={"slack_webhook": "https://hooks.example/x", "enabled": "1",
                                                    "with_clients": "1", "ev_disk_full": "1", "ev_offline": "1",
                                                    "evc_admin_added": "1"})
    db.execute("DELETE FROM notifications")
    n.emit("disk_full", "web01: Platte fast voll", "", host("web01"))
    n.emit("disk_full", "laptop7: Platte fast voll", "", host("laptop7"))
    n.emit("admin_added", "laptop7: Konto x hat jetzt Admin-Rechte", "", host("laptop7"))
    n.emit("admin_added", "web01: Konto x hat jetzt Admin-Rechte", "", host("web01"))
    sent = []
    n.slack_transport = lambda url, text: sent.append(text)
    n.deliver_pending()
    text = "\n".join(sent)
    assert "Platte fast voll" in text and "Admin-Rechte" in text and "KRITISCH: 2 Meldungen" in text
    assert "laptop7: Platte" not in text and "*web01*: Konto" not in text and text.count("web01") == 1
    # andere Seiten und Teiländerungen lassen die Auswahl für Clients stehen
    api.put("/api/v1/settings/notify", json={"slack": {"events": {"reboot": True}}})
    c = api.get("/api/v1/settings/notify").json()["slack"]["client_events"]
    assert c["admin_added"] and not c["disk_full"] and not c["reboot"]
    c = api.put("/api/v1/settings/notify", json={"slack": {"client_events": {"disk_full": True}}}).json()["slack"]
    assert c["client_events"]["disk_full"] and c["client_events"]["admin_added"] and c["events"]["reboot"]
    web.post("/settings/notification-events", data={"who": "clients", "ev_slack_security": "1"})
    c = api.get("/api/v1/settings/notify").json()["slack"]
    assert [k for k, on in c["client_events"].items() if on] == ["security"] and c["events"]["disk_full"]
    assert "Clients" in web.get("/settings/notification-events?who=clients").text
