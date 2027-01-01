"""Abgleich mit Sicherheitsmeldungen (OSV) – mit nachgebauter Datenquelle."""

import json
import urllib.error

from fastapi.testclient import TestClient

import syschecker_agent as agent
from conftest import enroll, make_report
from syschecker_server import vulns

USN = {"id": "USN-9000-1", "summary": "openssl vulnerabilities", "published": "2026-09-01T00:00:00Z",
       "upstream": ["CVE-2026-1111", "CVE-2026-2222"],
       "references": [{"type": "ADVISORY", "url": "https://ubuntu.com/security/notices/USN-9000-1"}],
       "affected": [
           {"package": {"name": "openssl", "ecosystem": "Ubuntu:24.04:LTS"},
            "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "3.0.13-0ubuntu3.5"}]}]},
           {"package": {"name": "openssl", "ecosystem": "Ubuntu:22.04:LTS"},
            "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "3.0.2-0ubuntu1.20"}]}]}]}
RLSA = {"id": "RLSA-2026:1234", "summary": "Important: openssl security update", "published": "2026-09-02T00:00:00Z",
        "aliases": ["CVE-2026-3333"],
        "affected": [{"package": {"name": "openssl", "ecosystem": "Rocky Linux:9"},
                      "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "1:3.0.7-28.el9_4"}]}]}]}


class FakeOsv:
    def __init__(self):
        self.files = {}
        self.index = {}
        self.calls = []
        self.flaky = set()

    def add(self, bucket, doc, ts):
        self.files[f"{bucket}/{doc['id']}.json"] = json.dumps(doc).encode()
        self.index.setdefault(bucket, []).insert(0, f"{ts},{doc['id']}")

    def __call__(self, url):
        from urllib.parse import unquote
        path = unquote(url.split("://", 1)[1].split("/", 1)[1])
        self.calls.append(path)
        bucket = path.rsplit("/", 1)[0]
        if path.endswith("modified_id.csv"):
            return "\n".join(self.index.get(bucket, [])).encode()
        if path in self.flaky:
            raise urllib.error.URLError("connection reset")
        if path not in self.files:
            raise urllib.error.HTTPError(url, 404, "not found", {}, None)
        return self.files[path]


def test_ecosystem_mapping():
    e = vulns.ecosystems_for
    assert e({"os_id": "ubuntu", "os_version": "24.04"})[0] == ["Ubuntu:24.04:LTS"]
    assert e({"os_id": "ubuntu", "os_version": "25.04"})[0] == ["Ubuntu:25.04"]
    assert e({"os_id": "debian", "os_version": "12"})[0] == ["Debian:12"]
    assert e({"os_id": "rocky", "os_version": "9.4"})[:1] == (["Rocky Linux:9"],)
    assert e({"os_id": "almalinux", "os_version": "9.4"})[0] == ["AlmaLinux:9"]
    assert e({"os_id": "sles", "os_version": "15.6"})[0] == ["SUSE:Linux Enterprise % 15 SP6",
                                                              "SUSE:Linux Enterprise 15 SP6"]
    assert e({"os_id": "opensuse-leap", "os_version": "15.6"})[1] == ["SUSE", "openSUSE"]
    assert e({"os_id": "fedora", "os_version": "40"}) is None and e({"os_id": "arch"}) is None


def test_parse_advisory():
    adv, rows = vulns.parse_advisory(RLSA, "Rocky Linux")
    assert adv["severity"] == "important" and adv["cves"] == "CVE-2026-3333"
    assert rows == [("Rocky Linux:9", "openssl", "0", "1:3.0.7-28.el9_4")]
    adv, rows = vulns.parse_advisory(USN, "Ubuntu")
    assert adv["cves"] == "CVE-2026-1111,CVE-2026-2222" and adv["url"].startswith("https://ubuntu.com")


def test_advisory_link_only_http():
    """Die Adresse steht als Link auf der Seite; aus einem eigenen OSV-Spiegel könnte auch javascript:… kommen."""
    doc = {"id": "X-1", "references": [{"type": "ADVISORY", "url": "javascript:alert(1)"}, {"type": "WEB", "url": None},
                                       {"type": "WEB", "url": "https://example.org/x"}]}
    assert vulns.parse_advisory(doc, "Ubuntu")[0]["url"] == "https://example.org/x"
    doc["references"] = doc["references"][:2]
    assert vulns.parse_advisory(doc, "Ubuntu")[0]["url"] == "https://osv.dev/vulnerability/X-1"


def test_sync_incremental_retry_and_404(app):
    db = app.state.db
    osv = FakeOsv()
    osv.add("Ubuntu", USN, "2026-09-01T10:00:00Z")
    osv.index["Ubuntu"].insert(0, "2026-09-02T00:00:00Z,UBUNTU-CVE-2026-1111")   # offene CVE: ignoriert
    osv.index["Ubuntu"].insert(0, "2026-09-03T00:00:00Z,USN-9001-1")             # zurückgezogen (404)
    assert vulns.sync(db, buckets=["Ubuntu"], fetch=osv) == {"Ubuntu": 1}
    assert not any("UBUNTU-CVE" in c for c in osv.calls)
    # zweiter Lauf: nichts Neues
    osv.calls.clear()
    assert vulns.sync(db, buckets=["Ubuntu"], fetch=osv) == {"Ubuntu": 0}
    assert osv.calls == ["Ubuntu/modified_id.csv"]
    # neue Meldung, die vorübergehend nicht ladbar ist -> nächstes Mal erneut versucht
    newer = dict(USN, id="USN-9002-1")
    osv.add("Ubuntu", newer, "2026-09-04T00:00:00Z")
    osv.flaky.add("Ubuntu/USN-9002-1.json")
    import syschecker_server.vulns as v
    orig_sleep = v.time.sleep
    v.time.sleep = lambda s: None
    try:
        assert vulns.sync(db, buckets=["Ubuntu"], fetch=osv) == {"Ubuntu": 0}
        assert "erneut versucht" in db.one("SELECT error FROM vuln_sync")["error"]
        osv.flaky.clear()
        assert vulns.sync(db, buckets=["Ubuntu"], fetch=osv) == {"Ubuntu": 1}
    finally:
        v.time.sleep = orig_sleep
    assert db.one("SELECT error, retry FROM vuln_sync") == {"error": "", "retry": "[]"}


def report_with(name, os_id, version, packages):
    r = make_report(name, packages=packages, updates=[])
    r["os"] = {"id": os_id, "version_id": version, "pretty_name": f"{os_id} {version}"}
    return r


def test_matching_on_report_and_notification(app, client, web):
    db = app.state.db
    osv = FakeOsv()
    osv.add("Ubuntu", USN, "2026-09-01T10:00:00Z")
    osv.add("Rocky Linux", RLSA, "2026-09-02T10:00:00Z")
    vulns.sync(db, buckets=["Ubuntu", "Rocky Linux"], fetch=osv)

    creds = enroll(client, "ubu01")
    a = TestClient(app)
    a.headers["Authorization"] = f"Bearer {creds['agent_token']}"
    old = [{"name": "libssl3t64", "version": "3.0.13-0ubuntu3.1", "arch": "amd64", "source": "openssl"},
           {"name": "openssl", "version": "3.0.13-0ubuntu3.1", "arch": "amd64"},
           {"name": "bash", "version": "5.2.21-2ubuntu4", "arch": "amd64"}]
    a.post("/api/v1/agent/report", json=report_with("ubu01", "ubuntu", "24.04", old))
    hits = db.query("SELECT advisory_id, package, fixed FROM vuln_hits WHERE host_id = ? ORDER BY package",
                    (creds["host_id"],))
    assert hits == [{"advisory_id": "USN-9000-1", "package": "libssl3t64", "fixed": "3.0.13-0ubuntu3.5"},
                    {"advisory_id": "USN-9000-1", "package": "openssl", "fixed": "3.0.13-0ubuntu3.5"}]
    assert db.get_host(creds["host_id"])["vuln_count"] == 1
    # Seiten
    page = web.get("/vulns").text
    assert "USN-9000-1" in page and "CVE-2026-1111" in page
    # Übersicht gruppiert je Meldung: betroffene Hosts als Links, Pakete einmal
    assert page.count('class="vuln-item') == 1 and f'href="/hosts/{creds["host_id"]}?tab=vulns"' in page
    assert ">libssl3t64<" in page and ">openssl<" in page
    assert "libssl3t64" in web.get(f"/hosts/{creds['host_id']}?tab=vulns").text
    assert "ubu01" in web.get("/vulns/USN-9000-1").text
    assert "mit bekannten Lücken" in web.get("/").text
    # Update eingespielt -> Treffer weg
    fixed = [dict(p, version="3.0.13-0ubuntu3.6") if p["name"] != "bash" else p for p in old]
    a.post("/api/v1/agent/report", json=report_with("ubu01", "ubuntu", "24.04", fixed))
    assert db.get_host(creds["host_id"])["vuln_count"] == 0

    # Rocky mit Epoch; neue Lücke nach dem ersten Inventar -> Benachrichtigung
    from syschecker_server import notify
    cfg = notify.load_config(db)
    cfg["slack"].update(enabled=True, webhook="https://hooks.slack.test/x")
    notify.save_config(db, cfg)
    creds = enroll(client, "rky01")
    r = TestClient(app)
    r.headers["Authorization"] = f"Bearer {creds['agent_token']}"
    r.post("/api/v1/agent/report", json=report_with("rky01", "rocky", "9.4",
                                                     [{"name": "bash", "version": "5.1.8-9.el9", "arch": "x86_64"}]))
    r.post("/api/v1/agent/report", json=report_with("rky01", "rocky", "9.4", [
        {"name": "bash", "version": "5.1.8-9.el9", "arch": "x86_64"},
        {"name": "openssl-libs", "version": "1:3.0.7-27.el9", "arch": "x86_64", "source": "openssl"}]))
    assert db.get_host(creds["host_id"])["vuln_count"] == 1
    note = db.one("SELECT * FROM notifications WHERE kind = 'vulnerability'")
    assert "rky01" in note["title"] and "RLSA-2026:1234" in note["body"] and "CVE-2026-3333" in note["body"]


def test_uncovered_systems_and_settings(app, client, web):
    creds = enroll(client, "fed01")
    a = TestClient(app)
    a.headers["Authorization"] = f"Bearer {creds['agent_token']}"
    a.post("/api/v1/agent/report", json=report_with("fed01", "fedora", "40", []))
    assert "fed01" in web.get("/vulns").text
    assert "keine Sicherheitsmeldungen" in web.get(f"/hosts/{creds['host_id']}?tab=vulns").text
    assert "err=" in web.post("/vulns/settings", data={"url": "ftp://x"}, follow_redirects=False).headers["location"]
    web.post("/vulns/settings", data={"enabled": "1", "url": "file:///srv/osv"})
    assert vulns.config(app.state.db)["url"] == "file:///srv/osv"


def test_agent_reports_source_packages():
    pkgs = agent.parse_dpkg_query("libssl3t64\t3.0.13-0ubuntu3.4\tamd64\tii \toptional\topenssl\t3.0.13-0ubuntu3.4\n"
                                  "bash\t5.2.21-2ubuntu4\tamd64\tii \trequired\tbash\t5.2.21-2ubuntu4\n"
                                  "linux-image-6.8.0-45-generic\t6.8.0-45.45\tamd64\tii \toptional\t"
                                  "linux-signed\t6.8.0-45.45.1\n")
    assert pkgs[0]["source"] == "openssl" and "source_version" not in pkgs[0]
    assert "source" not in pkgs[1]
    assert pkgs[2]["source"] == "linux-signed" and pkgs[2]["source_version"] == "6.8.0-45.45.1"
    rpm = agent.parse_rpm_qa("openssl-libs\t1:3.0.7-27.el9\tx86_64\t1700000000\topenssl-3.0.7-27.el9.src.rpm\n"
                             "gpg-pubkey\t0:fd431d51-4ae0493b\tnoarch\t1700000000\t(none)\n")
    assert rpm[0]["source"] == "openssl" and "source" not in rpm[1]


def test_hits_grouped_per_advisory():
    # eine Meldung, viele Kernel-Pakete: eine Karte, Versionen einmal, CVEs als Liste
    from syschecker_server import vulns as v
    rows = [{"advisory_id": "USN-8917-1", "summary": "linux, linux-aws", "severity": "", "cves": "CVE-1,CVE-2",
             "url": "", "published": "2026-10-01", "package": p, "installed": "6.8.0-142.142", "fixed": "6.8.0-147.147"}
            for p in ("linux-tools-6.8.0-142", "linux-headers-6.8.0-142")]
    rows.append({"advisory_id": "USN-1-1", "summary": "openssl", "severity": "high", "cves": "CVE-3", "url": "",
                 "published": "2025-01-01", "package": "libssl3", "installed": "3.0.1", "fixed": "3.0.2"})
    g = v.group_hits(rows)
    assert [x["id"] for x in g] == ["USN-1-1", "USN-8917-1"]                  # schwerste zuerst
    k = g[1]
    assert [p["name"] for p in k["packages"]] == ["linux-headers-6.8.0-142", "linux-tools-6.8.0-142"]
    assert k["same_versions"] == ("6.8.0-142.142", "6.8.0-147.147") and k["cves"] == ["CVE-1", "CVE-2"]


KERNEL_USN = {"id": "USN-8917-1", "summary": "Linux kernel vulnerabilities", "published": "2026-10-13T00:00:00Z",
              "upstream": ["CVE-2026-9001"],
              "affected": [{"package": {"name": "linux", "ecosystem": "Ubuntu:24.04:LTS"},
                            "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "6.8.0-147.147"}]}]}]}


def test_vulns_without_available_update_are_separated(app, client, web):
    """Kernel-Lücke, für die es in den Paketquellen noch kein Update gibt: angezeigt, aber als „noch kein Update“
    abgesetzt, kein Knopf „Sicherheitsupdates installieren“, Reiter nicht rot. Kommt das Kernel-Metapaket-Update,
    wird sie behebbar; ist der neue Kernel installiert, aber nicht gestartet: Neustart."""
    db = app.state.db
    osv = FakeOsv()
    osv.add("Ubuntu", USN, "2026-09-01T10:00:00Z")
    osv.add("Ubuntu", KERNEL_USN, "2026-10-13T10:00:00Z")
    vulns.sync(db, buckets=["Ubuntu"], fetch=osv)
    creds = enroll(client, "k01")
    a = TestClient(app)
    a.headers["Authorization"] = f"Bearer {creds['agent_token']}"
    hid = creds["host_id"]
    pk = [{"name": "linux-headers-6.8.0-142", "version": "6.8.0-142.142", "arch": "all", "source": "linux"},
          {"name": "linux-image-6.8.0-142-generic", "version": "6.8.0-142.142", "arch": "amd64", "source": "linux"},
          {"name": "openssl", "version": "3.0.13-0ubuntu3.1", "arch": "amd64"}]

    def send(packages, updates, kernel="6.8.0-142-generic"):
        r = report_with("k01", "ubuntu", "24.04", packages)
        r["updates"], r["kernel"] = updates, {"release": kernel, "installed": [kernel]}
        a.post("/api/v1/agent/report", json=r)
    send(pk, [])
    page = web.get(f"/hosts/{hid}?tab=vulns").text
    assert "Ohne verfügbares Update (2)" in page and "Sicherheitsupdates installieren" not in page
    assert "<strong>keine</strong> jetzt behebbar" in page and "noch kein Update" in page
    assert '<span class="tab-n">2</span>' in page                                 # nicht rot
    over = web.get("/vulns").text
    assert "noch kein Update" in over and "ico-emoji" in over
    # openssl-Update verfügbar, Kernel-Metapaket noch nicht: eine behebbar
    ossl = {"name": "openssl", "current_version": "3.0.13-0ubuntu3.1", "new_version": "3.0.13-0ubuntu3.5",
            "arch": "amd64", "source": "noble-security", "security": True}
    send(pk, [ossl])
    page = web.get(f"/hosts/{hid}?tab=vulns").text
    assert "<strong>1 jetzt behebbar</strong>" in page and "Sicherheitsupdates installieren" in page
    assert "Ohne verfügbares Update (1)" in page and 'tab-n crit">2' in page
    # Kernel-Metapaket kommt: auch der Kernel ist behebbar
    meta = {"name": "linux-generic", "current_version": "6.8.0.142.142", "new_version": "6.8.0.147.147",
            "arch": "amd64", "source": "noble-security", "security": True}
    send(pk, [ossl, meta])
    assert "Ohne verfügbares Update" not in web.get(f"/hosts/{hid}?tab=vulns").text
    # neuer Kernel installiert, läuft aber noch der alte: Neustart; danach nur noch altes Paket aufräumen
    pk2 = pk + [{"name": "linux-image-6.8.0-147-generic", "version": "6.8.0-147.147", "arch": "amd64", "source": "linux"}]
    send(pk2, [ossl])
    page = web.get(f"/hosts/{hid}?tab=vulns").text
    assert "Neustart nötig" in page and ">Neu starten</button>" in page
    send(pk2, [ossl], kernel="6.8.0-147-generic")
    page = web.get(f"/hosts/{hid}?tab=vulns").text
    assert "altes Paket – entfernen" in page and ">Alten Kernel entfernen (" in page
    # entfernt werden genau die Pakete des alten Kernels – nicht per autoremove (behält den Vorgänger-Kernel)
    assert 'name="type" value="remove"' in page and "linux-image-6.8.0-147" not in page.split("Alten Kernel entfernen")[0].rsplit("<form", 1)[-1]


def test_sync_runs_once_across_processes(app):
    """Der Abgleich hält eine Sperre in der Datenbank: läuft er in einem anderen Prozess oder auf einem anderen
    syschecker-Server, startet kein zweiter."""
    from syschecker_server import runlock
    db = app.state.db
    assert not vulns.running(db)
    assert runlock.acquire(db, vulns.RUNLOCK)
    try:
        assert vulns.running(db)
        assert vulns.start_background(db, None) is False
    finally:
        runlock.release(db, vulns.RUNLOCK)
    assert not vulns.running(db)


def test_scheduled_sync_does_not_crash(app, monkeypatch):
    """Der Zeitplan prüft die Sperre in der Datenbank (Fehler aus dem Umbau für mehrere Server)."""
    db = app.state.db
    started = []
    monkeypatch.setattr(vulns, "start_background", lambda *a, **k: started.append(1) or True)
    monkeypatch.setattr(vulns, "needed_buckets", lambda db_: ["Ubuntu"])
    monkeypatch.setattr(vulns, "config", lambda db_, s=None: {"enabled": "1", "url": "http://x"})
    tick = vulns.scheduled_task(db, None)
    tick(10 ** 10)
    assert started == [1]
