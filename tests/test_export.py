"""CSV-Export, PDF-Patch-Bericht und monatlicher Versand."""

import csv
import io
import json
import shutil
import subprocess
import time
from datetime import datetime

import pytest
from fastapi.testclient import TestClient

from conftest import enroll, make_report
from syschecker_server import export, notify, pdf, scheduling

DAY = 86400


def agent(app, client, name, **kw):
    creds = enroll(client, name)
    a = TestClient(app)
    a.headers["Authorization"] = f"Bearer {creds['agent_token']}"
    assert a.post("/api/v1/agent/report", json=make_report(name, **kw)).status_code == 200
    return creds["host_id"], a


def read_csv(data: bytes):
    assert data.startswith("﻿".encode())
    return list(csv.reader(io.StringIO(data.decode("utf-8-sig")), delimiter=";"))


def pdf_text(data: bytes, tmp_path) -> str:
    if not shutil.which("pdftotext"):
        pytest.skip("pdftotext fehlt")
    (tmp_path / "r.pdf").write_bytes(data)
    return subprocess.run(["pdftotext", "-layout", str(tmp_path / "r.pdf"), "-"], capture_output=True,
                          text=True, check=True).stdout


@pytest.fixture
def fleet(app, client):
    db = app.state.db
    web01, _ = agent(app, client, "web01")
    db01, a = agent(app, client, "db01", updates=[], packages=[{"name": "=HYPERLINK(1)", "version": "1", "arch": "amd64"}])
    # web01: Sicherheitsupdate seit 20 Tagen offen; im Monat 3 Pakete aktualisiert
    db.execute("UPDATE updates SET first_seen = ? WHERE host_id = ?", (int(time.time()) - 20 * DAY, web01))
    return db, web01, db01


def test_csv_exports(app, web, fleet):
    db, web01, db01 = fleet
    r = web.get("/export/hosts.csv")
    assert r.status_code == 200 and r.headers["content-type"].startswith("text/csv")
    assert "attachment" in r.headers["content-disposition"]
    rows = read_csv(r.content)
    assert rows[0][:3] == ["Host", "FQDN", "IP"] and {r[0] for r in rows[1:]} == {"web01", "db01"}
    rows = read_csv(web.get("/export/updates.csv").content)
    assert rows[1][:2] == ["web01", "openssl"] and rows[1][6] == "ja"
    rows = read_csv(web.get("/export/packages.csv").content)
    assert ["db01", "'=HYPERLINK(1)", "amd64", "1"] in rows          # keine Formel in Excel
    assert read_csv(web.get("/export/vulns.csv").content)[0][0] == "Host"
    assert read_csv(web.get("/export/health.csv").content)[0][1] == "Art"
    assert web.get("/export/nope.csv").status_code == 404
    r = web.get("/export/hosts.csv?group=gibtsnicht", follow_redirects=False)
    assert r.status_code == 303 and "Unbekannte" in r.headers["location"] or "Unbekannte" in r.text
    # nach Gruppe
    web.post("/groups", data={"name": "Datenbanken", "hostnames": "db*"})
    rows = read_csv(web.get("/export/hosts.csv?group=Datenbanken").content)
    assert [r[0] for r in rows[1:]] == ["db01"]
    assert db.one("SELECT COUNT(*) AS n FROM audit_log WHERE action = 'export.csv'")["n"] >= 5


def test_patch_report_data(app, fleet):
    db, web01, db01 = fleet
    tz = scheduling.timezone(db)
    now = time.time()
    month = f"{datetime.fromtimestamp(now, tz):%Y-%m}"
    start, end, label = export.month_bounds(month, tz)
    for i in range(3):
        db.execute("INSERT INTO package_events(host_id, ts, name, arch, action, old_version, new_version) "
                   "VALUES(?, ?, ?, 'amd64', 'upgraded', '1', '2')", (web01, int(start) + 60 + i, f"p{i}"))
    db.execute("INSERT INTO package_events(host_id, ts, name, arch, action) VALUES(?, ?, 'alt', 'amd64', 'upgraded')",
               (web01, int(start) - 10))                                   # Vormonat: zählt nicht
    db.execute("INSERT INTO jobs(host_id, type, status, created_at, finished_at) VALUES(?, 'upgrade', 'failed', ?, ?)",
               (web01, int(start) + 5, int(start) + 9))
    rep = export.patch_report(db, month, tz, at=now)
    rows = {r["hostname"]: r for r in rep["rows"]}
    assert rows["web01"]["status"] == "überfällig" and rows["web01"]["applied"] == 3
    assert rows["web01"]["oldest_days"] == 20 and rows["web01"]["jobs_failed"] == 1
    assert rows["db01"]["status"] == "aktuell" and rows["db01"]["applied"] == 0
    s = rep["summary"]
    assert (s["hosts"], s["overdue"], s["compliance"], s["applied"], s["patched_hosts"]) == (2, 1, 50, 3, 1)
    assert rep["partial"] and label in rep["label"]
    with pytest.raises(ValueError):
        export.month_bounds("2026-13", tz)
    assert export.previous_month(datetime(2026, 1, 15, tzinfo=tz).timestamp(), tz) == "2025-12"
    assert export.month_bounds("2026-12", tz)[2] == "Dezember 2026"


def test_patch_report_pdf_and_pages(app, web, fleet, tmp_path):
    db, web01, db01 = fleet
    r = web.get("/reports")
    assert r.status_code == 200 and "Patch-Bericht" in r.text
    month = export.previous_month(time.time(), scheduling.timezone(db))
    r = web.get(f"/reports/patch?month={month}")
    assert r.status_code == 200 and "überfällig" in r.text and "web01" in r.text
    r = web.get(f"/reports/patch?month={month}&format=pdf")
    assert r.headers["content-type"] == "application/pdf" and r.content.startswith(b"%PDF-1.4")
    text = pdf_text(r.content, tmp_path)
    assert "Patch-Bericht" in text and "überfällig" in text and "web01" in text and "Seite 1 von 1" in text
    rows = read_csv(web.get(f"/reports/patch?month={month}&format=csv").content)
    assert rows[0][0] == "Host" and len(rows) == 3
    assert "Monat" in web.get("/reports/patch?month=kaputt", follow_redirects=True).text
    # viele Hosts -> mehrere Seiten, Kopfzeile wiederholt, Umlaute und lange Texte gekürzt
    doc = pdf.PDF("Test", landscape=True, footer="Fuß")
    doc.heading("Größe – „Prüfung“ € …")
    doc.table(["Host", "Beschreibung"], [[f"h{i}", "sehr langer Text " * 20] for i in range(120)], [1, 3])
    text = pdf_text(doc.output(), tmp_path)
    assert "Größe – „Prüfung“ € …" in text and "Seite 4 von 4" in text and text.count("Beschreibung") == 4
    assert "h119" in text


def test_pdf_helpers():
    assert pdf.fit("abc", 1000, 10) == "abc"
    assert pdf.fit("x" * 200, 50, 10).endswith("…")
    assert pdf.wrap("eins zwei drei", pdf.text_width("eins zwei", 10), 10) == ["eins zwei", "drei"]
    assert pdf._esc("a(b)\\ä") == b"a\\(b\\)\\\\\\344"


def test_monthly_patch_report_mail(app, web, fleet):
    db, web01, db01 = fleet
    cfg = notify.load_config(db)
    cfg["email"].update(enabled=True, host="smtp.invalid", recipients=["ops@example.org"])
    notify.save_config(db, cfg)
    sent, fail = [], [True]

    def transport(c, rcpts, subject, body, attachments=None):
        if fail[0]:
            raise OSError("SMTP down")
        sent.append((rcpts, subject, body, attachments))
    app.state.notifier.email_transport = transport
    r = web.post("/schedules", data={"name": "Patch monatlich", "job_type": "patch_report", "target": "all",
                                     "days": ["0", "1", "2", "3", "4"], "time": "07:00"})
    assert r.status_code == 200 and "angelegt" in r.text
    sched = db.one("SELECT * FROM schedules WHERE job_type = 'patch_report'")
    now = time.time()
    s = app.state.settings
    scheduling.run_schedule(db, sched, s, now, app.state.notifier)
    assert "nächster Lauf versucht es erneut" in db.one("SELECT last_result FROM schedules")["last_result"]
    fail[0] = False
    scheduling.run_schedule(db, sched, s, now + 60, app.state.notifier)
    assert len(sent) == 1
    rcpts, subject, body, att = sent[0]
    assert rcpts == ["ops@example.org"] and "Patch-Bericht" in subject and "50 %" in body
    assert att[0][0].endswith(".pdf") and att[0][1].startswith(b"%PDF") and att[0][2] == "application/pdf"
    scheduling.run_schedule(db, sched, s, now + 120, app.state.notifier)       # gleicher Monat: nichts mehr
    assert len(sent) == 1 and "bereits versendet" in db.one("SELECT last_result FROM schedules")["last_result"]
    web.post(f"/schedules/{sched['id']}/run")                                  # von Hand: immer
    assert len(sent) == 2
    # nächster Monat -> wieder
    scheduling.run_schedule(db, sched, s, now + 32 * DAY, app.state.notifier)
    assert len(sent) == 3
    state = json.loads(db.get_setting(f"patch_report_sent:{sched['id']}"))
    assert state["complete"] and state["channels"] == ["email"]


def test_monthly_without_channels(app, fleet):
    db = fleet[0]
    msg = export.send_monthly(db, {"id": 9, "target": "all"}, db.list_hosts(), app.state.notifier, time.time())
    assert "nicht versendet" in msg


def test_send_email_with_attachment(monkeypatch):
    out = []

    class FakeSMTP:
        def __init__(self, *a, **kw):
            pass

        def starttls(self, **kw):
            pass

        def send_message(self, msg):
            out.append(msg)

        def quit(self):
            pass
    monkeypatch.setattr(notify.smtplib, "SMTP", FakeSMTP)
    notify.send_email({"host": "x", "port": 25, "security": "none"}, ["a@b.c"], "Betreff", "Text",
                      attachments=[("bericht.pdf", b"%PDF-1.4 x", "application/pdf")])
    att = [p for p in out[0].iter_attachments()]
    assert att[0].get_filename() == "bericht.pdf" and att[0].get_content() == b"%PDF-1.4 x"
