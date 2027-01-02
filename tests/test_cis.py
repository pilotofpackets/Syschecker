"""CIS-Abgleich: Prüfinhalt laden (Archiv mit SHA-512, Upload), Job an Linux-Hosts (nie Proxmox-Nodes), Agent holt
den Datastream und meldet das Ergebnis, Erfüllungsgrad mit Ausnahmen, Meldung bei Rückschritt, Seiten, Zeitplan,
Auswertung des OpenSCAP-Ergebnisses im Agent."""

import gzip
import hashlib
import io
import json
import zipfile

from fastapi.testclient import TestClient

import syschecker_agent as agent
from conftest import make_report
from syschecker_server import cis

NS = "http://checklists.nist.gov/xccdf/1.2"
PRE = "xccdf_org.ssgproject.content_rule_"


def datastream(extra_profile: bool = True) -> bytes:
    """Kleiner Datastream wie bei ComplianceAsCode: Profile, Value, Regeln mit CIS-Nummer und Shell-Behebung."""
    def rule(rid, title, cis_no, sev="medium", fix=""):
        return (f'<Rule id="{PRE}{rid}" selected="false" severity="{sev}"><title>{title}</title>'
                f'<description>Beschreibung von <html:code xmlns:html="http://www.w3.org/1999/xhtml">{rid}</html:code>'
                f'</description><rationale>Darum.</rationale>'
                f'<reference href="https://www.cisecurity.org/benchmark/ubuntu_linux/">{cis_no}</reference>'
                f'<reference href="https://www.cisecurity.org/controls/">5</reference>{fix}</Rule>')
    sel = "".join(f'<select idref="{PRE}{r}" selected="true"/>' for r in ("sshd_disable_root_login",
                                                                           "package_aide_installed", "accounts_tmout"))
    profiles = f'<Profile id="xccdf_org.ssgproject.content_profile_cis_level1_server"><title>L1</title>{sel}</Profile>'
    if extra_profile:
        profiles += (f'<Profile id="xccdf_org.ssgproject.content_profile_cis_level1_workstation"><title>W</title>{sel}'
                     f'</Profile>')
    profiles += f'<Profile id="xccdf_org.ssgproject.content_profile_standard"><title>S</title>{sel}</Profile>'
    fix = ('<fix system="urn:xccdf:fix:script:sh">var_tmout=\'<sub idref="xccdf_org.ssgproject.content_value_var_tmout" '
           'use="legacy"/>\'\necho TMOUT=$var_tmout</fix>')
    root_fix = '<fix system="urn:xccdf:fix:script:sh">sed -i x</fix>'      # ohne \" im f-String (Python 3.10)
    body = (f'<Benchmark xmlns="{NS}" id="xccdf_org.ssgproject.content_benchmark_UBUNTU_24-04"><title>Guide</title>'
            f'<version>0.1.83</version>{profiles}'
            f'<Value id="xccdf_org.ssgproject.content_value_var_tmout"><value selector="15_min">900</value>'
            f'<value>600</value></Value>'
            f'<Group id="g1"><title>G</title>{rule("sshd_disable_root_login", "Disable SSH Root Login", "5.1.20", fix=root_fix)}'
            f'{rule("package_aide_installed", "Install AIDE", "6.3.1")}'
            f'{rule("accounts_tmout", "Set Interactive Session Timeout", "5.4.3.2", "low", fix)}'
            f'{rule("not_in_cis", "Nicht im Profil", "9.9")}</Group></Benchmark>')
    return (f'<?xml version="1.0"?><ds:data-stream-collection xmlns:ds="http://scap.nist.gov/schema/scap/source/1.2">'
            f'<ds:component id="xccdf">{body}</ds:component><ds:component id="oval"><oval>viel</oval></ds:component>'
            f'</ds:data-stream-collection>').encode()


def release_zip() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("scap-security-guide-0.1.83/ssg-ubuntu2404-ds.xml", datastream())
        zf.writestr("scap-security-guide-0.1.83/ssg-debian12-ds.xml", datastream(extra_profile=False))
        zf.writestr("scap-security-guide-0.1.83/ssg-fedora-ds.xml", datastream())      # nicht unterstützt
        zf.writestr("scap-security-guide-0.1.83/README.md", "x")
    return buf.getvalue()


def fake_fetch(archive: bytes, bad_sum: bool = False):
    def fetch(url, dest):
        if url.endswith(".sha512"):
            digest = "0" * 128 if bad_sum else hashlib.sha512(archive).hexdigest()
            dest.write(f"{digest}  scap-security-guide-0.1.83.zip\n".encode())
        else:
            assert url == "https://github.com/ComplianceAsCode/content/releases/download/v0.1.83/" \
                          "scap-security-guide-0.1.83.zip"
            dest.write(archive)
    return fetch


def agent_client(app, name, os_version="24.04", os_id="ubuntu"):
    c = TestClient(app)
    r = c.post("/api/v1/agent/enroll", json={"enroll_token": "enroll-123", "machine_id": name + "-mid2",
                                             "hostname": name})
    assert r.status_code == 200, r.text
    c.headers["Authorization"] = f"Bearer {r.json()['agent_token']}"
    rep = make_report(name, os_version=os_version)
    rep["machine_id"] = name + "-mid2"
    rep["os"] = {"id": os_id, "version_id": os_version, "pretty_name": f"{os_id} {os_version}"}
    assert c.post("/api/v1/agent/report", json=rep).status_code == 200
    return r.json()["host_id"], c


def result(fails=("package_aide_installed",), job_id=None):
    rules = [{"id": "sshd_disable_root_login", "t": "Disable SSH Root Login", "r": "pass", "s": "medium",
              "c": ["5.1.20"]},
             {"id": "package_aide_installed", "t": "Install AIDE", "r": "pass", "s": "medium", "c": ["6.3.1"]},
             {"id": "accounts_tmout", "t": "Set Interactive Session Timeout", "r": "notchecked", "s": "low",
              "c": ["5.4.3.2"]},
             {"id": "kaputt id!", "t": "x", "r": "fail", "s": "x", "c": []}]
    for r in rules:
        if r["id"] in fails:
            r["r"] = "fail"
    return {"product": "ubuntu2404", "profile": "cis_level1_server", "version": "0.1.83", "rules": rules,
            "counts": {}, "duration": 150, "job_id": job_id}


def test_index_datastream_reads_profiles_rules_and_fix(tmp_path):
    p = tmp_path / "ds.xml"
    p.write_bytes(datastream())
    idx = cis.index_datastream(str(p))
    assert idx["version"] == "0.1.83"
    assert idx["profiles"] == ["cis_level1_server", "cis_level1_workstation"]       # „standard“ ist kein CIS-Profil
    assert set(idx["rules"]) == {"sshd_disable_root_login", "package_aide_installed", "accounts_tmout"}
    r = idx["rules"]["accounts_tmout"]
    assert r["cis"] == ["5.4.3.2"] and r["severity"] == "low" and r["rationale"] == "Darum."
    assert "var_tmout='600'" in r["fix"]                                          # Standardwert eingesetzt
    assert "accounts_tmout" in idx["rules"]["accounts_tmout"]["description"]


def test_download_checks_sha512_and_imports_supported_products(app):
    db = app.state.db
    archive = release_zip()
    try:
        cis.download_and_import(db, "admin", fetch=fake_fetch(archive, bad_sum=True))
        raise AssertionError("falsche Prüfsumme muss abgelehnt werden")
    except ValueError as e:
        assert "SHA-512" in str(e)
    assert not cis.content(db)
    task = db.one("SELECT * FROM tasks WHERE kind = 'cis_content' ORDER BY id DESC LIMIT 1")
    assert task["status"] == "failed" and "SHA-512" in task["message"]
    res = cis.download_and_import(db, "admin", fetch=fake_fetch(archive))
    assert sorted(p["product"] for p in res["products"]) == ["debian12", "ubuntu2404"]   # fedora nicht
    content = {c["product"]: c for c in cis.content(db)}
    assert content["ubuntu2404"]["profiles"] == ["cis_level1_server", "cis_level1_workstation"]
    raw = gzip.decompress(cis.content_blob(db, "ubuntu2404"))
    assert hashlib.sha256(raw).hexdigest() == content["ubuntu2404"]["sha256"]
    assert cis.rule_detail(db, "ubuntu2404", "sshd_disable_root_login")["fix"] == "sed -i x"
    assert db.one("SELECT status FROM tasks WHERE id = ?", (res["task_id"],))["status"] == "success"


def test_scan_job_eligibility_agent_flow_exceptions_and_regression(app, api):
    db = app.state.db
    hid, agent_c = agent_client(app, "web01")
    # ohne Prüfinhalt: Grund statt Job
    r = api.post(f"/api/v1/hosts/{hid}/cis/scan")
    assert r.status_code == 409 and "noch nicht geladen" in r.json()["detail"]
    cis.download_and_import(db, "admin", fetch=fake_fetch(release_zip()))
    r = api.post(f"/api/v1/hosts/{hid}/cis/scan")
    assert r.status_code == 200, r.text
    jid = r.json()["job_id"]
    job = db.get_job(jid)
    assert job["type"] == "cis_scan" and job["params"]["product"] == "ubuntu2404" and \
        job["params"]["profile"] == "cis_level1_server" and len(job["params"]["sha256"]) == 64
    assert api.post(f"/api/v1/hosts/{hid}/cis/scan").json()["job_id"] == jid          # nicht doppelt
    # Agent holt den Datastream (mit Token), Prüfsumme passt
    assert TestClient(app).get("/api/v1/agent/cis/content/ubuntu2404").status_code == 401
    blob = agent_c.get("/api/v1/agent/cis/content/ubuntu2404")
    assert blob.status_code == 200
    assert hashlib.sha256(gzip.decompress(blob.content)).hexdigest() == job["params"]["sha256"]
    # erstes Ergebnis: AIDE fehlt
    events = []

    class N:
        def emit(self, kind, title, body="", host=None, **kw):
            events.append((kind, title, body))
    cis.notifier = N()
    try:
        r = agent_c.post("/api/v1/agent/cis", json=result(job_id=jid))
        assert r.status_code == 200, r.text
        assert r.json() == {"ok": True, "score": 50.0, "passed": 1, "failed": 1}
        assert not events                                         # erster Abgleich: nichts „nicht mehr erfüllt“
        view = api.get(f"/api/v1/hosts/{hid}/cis").json()
        assert view["scanned"] and view["profile_name"] == "Level 1 Server" and view["score"] == 50.0
        assert [x["id"] for x in view["rules"]] == ["sshd_disable_root_login", "accounts_tmout",
                                                     "package_aide_installed"]           # nach CIS-Nummer, ohne kaputte
        # Ausnahme für AIDE -> 100 %
        assert api.put(f"/api/v1/hosts/{hid}/cis/exceptions/package_aide_installed",
                       json={"reason": ""}).status_code == 400
        assert api.put(f"/api/v1/hosts/{hid}/cis/exceptions/package_aide_installed",
                       json={"reason": "Wazuh statt AIDE"}).status_code == 200
        assert api.get(f"/api/v1/hosts/{hid}/cis").json()["score"] == 100.0
        assert api.delete(f"/api/v1/hosts/{hid}/cis/exceptions/package_aide_installed").status_code == 200
        # Rückschritt: Root-Login war erfüllt, jetzt nicht mehr -> Meldung
        agent_c.post("/api/v1/agent/cis", json=result(fails=("package_aide_installed", "sshd_disable_root_login")))
        assert events and events[-1][0] == "cis_regression" and "5.1.20 Disable SSH Root Login" in events[-1][2]
        assert "package_aide_installed" not in events[-1][2]       # war schon vorher nicht erfüllt
        # globale Ausnahme (Admin) gilt für alle Hosts
        assert api.put("/api/v1/cis/exceptions/sshd_disable_root_login", json={"reason": "Jump-Host"}).status_code == 200
        assert api.get(f"/api/v1/hosts/{hid}/cis").json()["failed"] == 1
        hist = api.get(f"/api/v1/hosts/{hid}/cis").json()["history"]
        assert [h["failed"] for h in hist] == [1, 2]
    finally:
        cis.notifier = None
    over = api.get("/api/v1/cis").json()
    row = next(h for h in over["hosts"] if h["host_id"] == hid)
    assert row["scanned"] and row["eligible"] and over["top_failing"][0]["id"] == "package_aide_installed"
    csv = api.get("/api/v1/cis.csv")
    assert csv.status_code == 200 and "Install AIDE" in csv.text and "Jump-Host" in csv.text
    # ungültiges Ergebnis
    assert agent_c.post("/api/v1/agent/cis", json={"product": "fedora", "profile": "x", "rules": []}).status_code == 422


def test_not_for_proxmox_windows_or_unsupported(app, api):
    db = app.state.db
    cis.download_and_import(db, "admin", fetch=fake_fetch(release_zip()))
    pve, _ = agent_client(app, "pve1", os_version="12")
    db.execute("UPDATE hosts SET pve_node = 1, os_id = 'debian' WHERE id = ?", (pve,))
    r = api.post(f"/api/v1/hosts/{pve}/cis/scan")
    assert r.status_code == 409 and "Proxmox-Node" in r.json()["detail"]
    old, _ = agent_client(app, "old", os_version="18.04")
    r = api.post(f"/api/v1/hosts/{old}/cis/scan")
    assert r.status_code == 409 and "noch nicht unterstützt" in r.json()["detail"]
    # Generischer Job-Endpunkt: ohne Parameter abgelehnt, Windows nie
    r = api.post(f"/api/v1/hosts/{old}/jobs", json={"type": "cis_scan"})
    assert r.status_code == 400
    # Proxmox-Node: auch ein direkt angelegter Job wird nie ausgeliefert
    jid = db.create_job(pve, "cis_scan", {"product": "debian12", "profile": "cis_level1_server", "sha256": "a" * 64})
    assert db.get_job(jid)["status"] == "failed"
    # Debian 12 hat im Test nur das Server-Profil: Clients mit Workstation-Profil bekommen einen Grund
    deb, _ = agent_client(app, "deb-client", os_version="12", os_id="debian")
    db.execute("UPDATE hosts SET role = 'client' WHERE id = ?", (deb,))
    assert "fehlt im geladenen Inhalt" in cis.eligibility(db, db.get_host(deb))[2]
    cis.save_config(db, 1, False, True, 7, 2)
    assert cis.eligibility(db, db.get_host(deb))[2] == ""


def test_schedule_creates_due_jobs_once_at_hour(app):
    db = app.state.db
    cis.download_and_import(db, "admin", fetch=fake_fetch(release_zip()))
    hid, _ = agent_client(app, "web02")
    cfg = cis.config(db)
    tick = cis.scheduled_task(db)
    from datetime import datetime
    from syschecker_server import usertz
    at = datetime.now(usertz.server_zone(db)).replace(hour=cfg["hour"], minute=5, second=0).timestamp()
    db.execute("UPDATE hosts SET last_seen = ? WHERE id = ?", (int(at), hid))
    tick(at - 7200)                                     # falsche Stunde: nichts
    assert not db.query("SELECT id FROM jobs WHERE host_id = ? AND type = 'cis_scan'", (hid,))
    tick(at)
    tick(at + 60)                                       # selber Tag: nicht noch einmal
    assert len(db.query("SELECT id FROM jobs WHERE host_id = ? AND type = 'cis_scan'", (hid,))) == 1
    cis.save_config(db, 1, True, False, 7, cfg["hour"])
    assert cis.config(db)["auto"] is False


def test_web_pages_settings_upload_and_exception(app, web, tmp_path):
    db = app.state.db
    page = web.get("/cis")
    assert page.status_code == 200 and "Noch kein Prüfinhalt geladen" in page.text
    # Upload eines einzelnen Datastreams
    r = web.post("/cis/content/upload", files={"file": ("ssg-ubuntu2404-ds.xml", datastream(), "text/xml")},
                 follow_redirects=False)
    assert r.status_code == 303 and "msg=" in r.headers["location"], r.headers["location"]
    r = web.post("/cis/content/upload", files={"file": ("irgendwas.txt", b"hallo", "text/plain")},
                 follow_redirects=False)
    assert "err=" in r.headers["location"]
    hid, agent_c = agent_client(app, "web03")
    r = web.post(f"/hosts/{hid}/cis/scan", follow_redirects=False)
    assert r.status_code == 303 and "msg=" in r.headers["location"]
    agent_c.post("/api/v1/agent/cis", json=result())
    page = web.get(f"/hosts/{hid}?tab=cis")
    assert page.status_code == 200 and "Install AIDE" in page.text and "1 von 2 Regeln erfüllt" in page.text
    page = web.get(f"/hosts/{hid}?tab=cis&show=all&rule=sshd_disable_root_login")
    assert "dlg-cis-rule" in page.text and "sed -i x" in page.text and "Darum." in page.text
    r = web.post(f"/hosts/{hid}/cis/exception", data={"rule": "package_aide_installed", "reason": "Wazuh"},
                 follow_redirects=False)
    assert "msg=" in r.headers["location"]
    assert "package_aide_installed" in cis.exceptions_for(db, hid)
    page = web.get("/cis")
    assert page.status_code == 200 and "web03" in page.text and "Wazuh" in page.text
    r = web.post("/cis/settings", data={"level": "2", "workstation_for_clients": "1", "auto": "1",
                                        "interval_days": "14", "hour": "3", "version": "0.1.84",
                                        "url": cis.RELEASE_URL}, follow_redirects=False)
    assert "msg=" in r.headers["location"] and cis.config(db)["level"] == 2
    r = web.post("/cis/settings", data={"level": "1", "interval_days": "0", "hour": "3", "version": "x",
                                        "url": cis.RELEASE_URL}, follow_redirects=False)
    assert "err=" in r.headers["location"]
    assert "CIS-Abgleich" in web.get("/baseline").text                         # Unternavigation Sicherheit


def test_agent_parses_results_and_runs_scan(tmp_path, monkeypatch):
    results = (f'<Benchmark xmlns="{NS}"><version>0.1.83</version>'
               f'<Group id="g"><Rule id="{PRE}a" severity="high"><title>Regel A</title>'
               f'<reference href="https://www.cisecurity.org/benchmark/ubuntu_linux/">1.2.3</reference></Rule>'
               f'<Rule id="{PRE}b" severity="low"><title>Regel B</title></Rule>'
               f'<Rule id="{PRE}c" severity="low"><title>Regel C</title></Rule></Group>'
               f'<TestResult id="t"><profile idref="xccdf_org.ssgproject.content_profile_cis_level1_server"/>'
               f'<rule-result idref="{PRE}a" severity="high"><result>fail</result></rule-result>'
               f'<rule-result idref="{PRE}b" severity="low"><result>pass</result></rule-result>'
               f'<rule-result idref="{PRE}c" severity="low"><result>notselected</result></rule-result>'
               f'<score system="urn:xccdf:scoring:default" maximum="100">50.0</score></TestResult></Benchmark>')
    p = tmp_path / "results.xml"
    p.write_text(results)
    d = agent.cis_parse(str(p))
    assert d["profile"] == "cis_level1_server" and d["version"] == "0.1.83" and d["score"] == 50.0
    assert d["counts"] == {"fail": 1, "pass": 1}
    assert d["rules"][0] == {"id": "a", "t": "Regel A", "r": "fail", "s": "high", "c": ["1.2.3"]}

    # ganzer Ablauf mit Attrappen: oscap fehlt -> wird installiert, Inhalt vom Server, Ergebnis zurück
    ds = datastream()
    sha = hashlib.sha256(ds).hexdigest()
    monkeypatch.setattr(agent, "CIS_DIR", str(tmp_path / "cis"))
    installed = {"oscap": False}

    class Backend:
        name = "apt"

        def refresh(self):
            return 0, "", ""

        def install(self, pkgs):
            assert pkgs == ["openscap-scanner"]
            installed["oscap"] = True
            return 0, "installiert\n", ""
    monkeypatch.setattr(agent.shutil, "which", lambda n: ("/usr/bin/oscap" if installed["oscap"] else None)
                        if n == "oscap" else None)

    def fake_run(cmd, timeout=600, env=None, check=False):
        if cmd[-1] == "--version":
            return 0, "OpenSCAP command line tool (oscap) 1.3.9\n", ""
        assert cmd[:3] == ["nice", "-n", "19"] and "--profile" in cmd
        assert cmd[cmd.index("--profile") + 1] == "xccdf_org.ssgproject.content_profile_cis_level1_server"
        out = cmd[cmd.index("--results") + 1]
        with open(out, "w") as f:
            f.write(results)
        return 2, "Title\tRegel A\nResult\tfail\n", ""
    monkeypatch.setattr(agent, "run", fake_run)
    sent = {}

    class Client:
        def fetch(self, path, limit=0, auth=False):
            assert path == "/api/v1/agent/cis/content/ubuntu2404" and auth
            return gzip.compress(ds)

        def request(self, method, path, payload=None):
            sent.update(method=method, path=path, payload=payload)
            return {"ok": True}
    rc, out, err = agent.cis_scan({"product": "ubuntu2404", "profile": "cis_level1_server", "sha256": sha},
                                  Backend(), Client(), 77)
    assert rc == 0, err
    assert "installiere openscap-scanner" in out and "1 erfüllt, 1 nicht erfüllt" in out
    assert sent["path"] == "/api/v1/agent/cis" and sent["payload"]["job_id"] == 77 and \
        sent["payload"]["product"] == "ubuntu2404" and sent["payload"]["rules"][0]["id"] == "a"
    # zweiter Lauf: Inhalt aus dem Zwischenspeicher (kein fetch)
    Client.fetch = lambda *a, **k: (_ for _ in ()).throw(AssertionError("nicht erneut laden"))
    rc, out, err = agent.cis_scan({"product": "ubuntu2404", "profile": "cis_level1_server", "sha256": sha},
                                  Backend(), Client(), 78)
    assert rc == 0 and "Zwischenspeicher" in out
    # falsche Prüfsumme -> abgebrochen
    rc, out, err = agent.cis_scan({"product": "ubuntu2404", "profile": "cis_level1_server", "sha256": "b" * 64},
                                  Backend(), type("C", (), {"fetch": lambda *a, **k: gzip.compress(ds)})(), 79)
    assert rc == 1 and "Prüfsumme" in err
    assert agent.cis_scan({"product": "../x", "profile": "p", "sha256": sha}, Backend(), None)[0] == 2
    # Proxmox-Node: der Agent lehnt den Auftrag ab
    monkeypatch.setattr(agent, "is_proxmox_node", lambda: True)
    status, rc, output, _ = agent.execute_job({"id": 1, "type": "cis_scan", "params": {}}, Backend(), {}, {})
    assert status == "failed" and "Proxmox-Node" in output
    assert json.dumps(sent["payload"])                                            # JSON-fähig
