"""Übersicht: Sicherheitsupdates stehen für sich, „Updates“ zählt nur die übrigen – nicht beide doppelt."""

import re

from fastapi.testclient import TestClient

from conftest import enroll, make_report


def report(client, app, name, updates):
    creds = enroll(client, name)
    a = TestClient(app)
    a.headers["Authorization"] = f"Bearer {creds['agent_token']}"
    assert a.post("/api/v1/agent/report", json=make_report(name, updates=updates)).status_code == 200
    return creds["host_id"]


def cell(page, hid):
    row = page[page.index(f'href="/hosts/{hid}"'):]
    row = row[:row.index("</tr>")]
    return re.sub(r"\s+", " ", re.sub(r"<[^>]+>", " ", row))


def upd(name, security):
    return {"name": name, "current_version": "1", "new_version": "2", "arch": "amd64",
            "source": "noble-security" if security else "noble-updates", "security": security}


def test_security_not_counted_twice(app, client, web):
    only_sec = report(client, app, "sec01", [upd("openssl", True), upd("curl", True)])
    mixed = report(client, app, "mix01", [upd("openssl", True), upd("vim", False), upd("git", False), upd("jq", False)])
    plain = report(client, app, "plain01", [upd("vim", False)])
    none = report(client, app, "none01", [])
    page = web.get("/").text
    assert "2 Sicherheit" in cell(page, only_sec) and "Updates" not in cell(page, only_sec)
    assert "aktuell" not in cell(page, only_sec)
    assert "1 Sicherheit" in cell(page, mixed) and "3 Updates" in cell(page, mixed)
    assert "Sicherheit" not in cell(page, plain) and "1 Update " in cell(page, plain)
    assert "aktuell" in cell(page, none)
