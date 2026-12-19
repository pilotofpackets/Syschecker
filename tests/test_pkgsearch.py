"""Paketquellen durchsuchen: Agent (apt, dnf, zypper, pacman, nur lesen), Auftrag unter Jobs, Treffer in den Katalog."""

from fastapi.testclient import TestClient

import syschecker_agent as agent
from conftest import enroll, make_report
from syschecker_server import pkgcatalog, pkgsearch, windows
from test_pve_nodes import pve_node
from test_windows_agent import win_report


class Backend:
    def __init__(self, name):
        self.name = name


def fake_run(monkeypatch, answers):
    calls = []

    def run(cmd, timeout=600, env=None, check=False):
        calls.append(cmd)
        for prefix, result in answers.items():
            if " ".join(cmd).startswith(prefix):
                return result
        return 1, "", "unerwartet: " + " ".join(cmd)
    monkeypatch.setattr(agent, "run", run)
    return calls


APT_SEARCH = ("nginx - small, powerful, scalable web/proxy server\n"
              "nginx-extras - nginx web/proxy server (extended version)\n"
              "libnginx-mod-http-geoip - GeoIP HTTP module for Nginx\n")
APT_POLICY = ("nginx:\n  Installed: (none)\n  Candidate: 1.24.0-2ubuntu7.1\n  Version table:\n"
              "nginx-extras:\n  Installed: (none)\n  Candidate: 1.24.0-2ubuntu7.1\n"
              "libnginx-mod-http-geoip:\n  Installed: (none)\n  Candidate: (none)\n")


def test_agent_apt_search_ranked_with_versions(monkeypatch):
    calls = fake_run(monkeypatch, {"apt-cache search": (0, APT_SEARCH, ""), "apt-cache policy": (0, APT_POLICY, "")})
    rc, out, err = agent.pkg_search({"query": "nginx"}, Backend("apt"))
    assert rc == 0 and out.startswith("#syschecker-pkg-search 1 manager=apt query=nginx")
    res = pkgsearch.parse(out)
    assert res["manager"] == "apt" and res["note"] == "3 Pakete gefunden"
    assert [i["name"] for i in res["items"]] == ["nginx", "nginx-extras", "libnginx-mod-http-geoip"]   # genau, Anfang, Rest
    assert res["items"][0]["version"] == "1.24.0-2ubuntu7.1" and res["items"][2]["version"] == ""
    assert res["items"][0]["summary"] == "small, powerful, scalable web/proxy server"
    assert calls[0] == ["apt-cache", "search", "--names-only", "nginx"]
    fake_run(monkeypatch, {"apt-cache search": (0, "g++ - GNU C++ compiler\n", ""), "apt-cache policy": (0, "", "")})
    assert agent.pkg_search({"query": "g++"}, Backend("apt"))[0] == 0
    # nur Namen-Zeichen, sonst gar kein Befehl
    for bad in ("x", "nginx; rm -rf /", "-nginx", "a" * 65, "$(id)"):
        try:
            agent.pkg_search({"query": bad}, Backend("apt"))
            raise AssertionError(bad)
        except ValueError:
            pass


def test_agent_dnf_zypper_pacman(monkeypatch):
    fake_run(monkeypatch, {"/usr/bin/dnf -q repoquery": (0, "nginx\t1.20.1-14.el9\tA high performance web server\n\n"
                                                   "nginx\t1.20.1-14.el9\tA high performance web server\n"
                                                   "nginx-mod-stream\t1.20.1-14.el9\tNginx stream modules\n", "")})
    monkeypatch.setattr(agent.shutil, "which", lambda x: "/usr/bin/" + x if x == "dnf" else None)
    res = pkgsearch.parse(agent.pkg_search({"query": "nginx"}, Backend("dnf"))[1])
    assert [(i["name"], i["version"]) for i in res["items"]] == [("nginx", "1.20.1-14.el9"),
                                                                 ("nginx-mod-stream", "1.20.1-14.el9")]
    xml = ('<?xml version="1.0"?><stream><search-result version="0.0"><solvable-list>'
           '<solvable status="not-installed" name="nginx" summary="A HTTP server" kind="package" edition="1.21.5-1.1"/>'
           '<solvable status="not-installed" name="nginx-source" summary="Source" kind="package" edition="1.21.5"/>'
           '</solvable-list></search-result></stream>')
    fake_run(monkeypatch, {"zypper": (0, xml, "")})
    res = pkgsearch.parse(agent.pkg_search({"query": "nginx"}, Backend("zypper"))[1])
    assert res["items"][0] == {"name": "nginx", "version": "1.21.5-1.1", "label": "", "summary": "A HTTP server"}
    fake_run(monkeypatch, {"zypper": (104, '<?xml version="1.0"?><stream></stream>', "")})
    assert pkgsearch.parse(agent.pkg_search({"query": "nixda"}, Backend("zypper"))[1])["items"] == []
    pac = ("extra/nginx 1.26.2-1 [installed]\n    Lightweight HTTP server\n"
           "extra/certbot-nginx 2.11.0-1\n    Nginx plugin for Let's Encrypt\n"
           "extra/angie 1.7.0-1\n    nginx fork\n")
    fake_run(monkeypatch, {"pacman -Ss": (0, pac, "")})
    res = pkgsearch.parse(agent.pkg_search({"query": "nginx"}, Backend("pacman"))[1])
    assert [i["name"] for i in res["items"]] == ["nginx", "certbot-nginx"]          # nur Treffer im Namen
    assert res["items"][0]["summary"] == "Lightweight HTTP server"
    try:
        agent.pkg_search({"query": "nginx"}, Backend("none"))
        raise AssertionError("ohne Paketmanager")
    except RuntimeError:
        pass


def test_agent_refuses_on_proxmox_node(monkeypatch):
    monkeypatch.setattr(agent, "is_proxmox_node", lambda: True)
    status, rc, output, _ = agent.execute_job({"id": 1, "type": "pkg_search", "params": {"query": "nginx"}},
                                              Backend("apt"), {}, {})
    assert status == "failed" and "Proxmox-Node" in output


def linux_host(app, client, name="ref01", version="0.11.33", manager="apt"):
    creds = enroll(client, name)
    a = TestClient(app)
    a.headers["Authorization"] = f"Bearer {creds['agent_token']}"
    rep = make_report(name)
    rep.update(agent_version=version, package_manager=manager)
    assert a.post("/api/v1/agent/report", json=rep).status_code == 200
    return creds["host_id"], a


def finish(a, output):
    jobs = a.get("/api/v1/agent/jobs").json()["jobs"]
    assert [j["type"] for j in jobs] == ["pkg_search"]
    assert jobs[0]["params"]["query"]
    a.post(f"/api/v1/agent/jobs/{jobs[0]['id']}", json={"status": "success", "exit_code": 0, "output": output})
    return jobs[0]


def test_web_search_job_results_and_add(app, client, web):
    db = app.state.db
    hid, a = linux_host(app, client)
    pve_id, _ = pve_node(client)
    mac = enroll(client, "mac01")["host_id"]
    db.execute("UPDATE hosts SET os_id = 'macos', pkg_manager = 'brew' WHERE id = ?", (mac,))
    ids = [h["id"] for h in pkgsearch.reference_hosts(db)]
    assert hid in ids and pve_id not in ids and mac not in ids                    # nie Proxmox-Nodes, nie Macs
    page = web.get("/package-catalog").text
    assert "In Paketquellen suchen" in page and f'value="{hid}"' in page and f'value="{pve_id}"' not in page

    r = web.post("/package-catalog/search", data={"host": pve_id, "q": "nginx"}, follow_redirects=False)
    assert "err=" in r.headers["location"]                                        # Proxmox-Node abgelehnt
    assert not db.query("SELECT 1 FROM jobs WHERE type = 'pkg_search'")
    r = web.post("/package-catalog/search", data={"host": hid, "q": "ngi nx"}, follow_redirects=False)
    assert "err=" in r.headers["location"]

    r = web.post("/package-catalog/search", data={"host": hid, "q": "nginx"}, follow_redirects=False)
    url = r.headers["location"]
    jid = int(url.rsplit("/", 1)[1])
    page = web.get(url).text
    assert "Wartet auf den Agent" in page and "pkgsearch-wait" in page
    assert "Paketquellen durchsuchen" in web.get("/jobs").text                     # steht unter Jobs
    assert "Treffer ansehen" in web.get(f"/jobs/{jid}").text
    pkgcatalog.save(db, pkgcatalog.clean({"name": "nginx-extras", "category": "Web"}))
    job = finish(a, "#syschecker-pkg-search 1 manager=apt query=nginx\n# 2 Pakete gefunden\n"
                    "nginx\t1.24.0-2ubuntu7.1\tsmall, powerful, scalable web/proxy server\n"
                    "nginx-extras\t1.24.0-2ubuntu7.1\tnginx web/proxy server (extended version)\n")
    assert job["params"]["min_agent"] == "0.11.33"
    page = web.get(url).text
    assert "pkgsearch-wait" not in page and "2 Treffer" in page and "im Katalog" in page
    assert 'value="nginx-extras" aria-label="nginx-extras" disabled' in page
    r = web.post(f"{url}/add", data={"names": ["nginx", "nginx-extras", "evil;x"], "category": "Web"},
                 follow_redirects=False)
    assert r.headers["location"].startswith("/package-catalog?msg=")
    entry = next(e for e in pkgcatalog.entries(db) if e["name"] == "nginx")
    assert entry["category"] == "Web" and entry["description"] == "small, powerful, scalable web/proxy server"
    assert web.post(f"{url}/add", data={"names": ["nginx"]}, follow_redirects=False).headers["location"].find("err=") > 0
    assert any(r["action"] == "pkgcatalog.search" for r in db.query("SELECT action FROM audit_log"))


def test_old_agent_gets_clear_message_and_windows_search(app, client, web, api):
    db = app.state.db
    old, a_old = linux_host(app, client, "old01", version="0.11.32")
    jid = pkgsearch.start(db, old, "htop", "admin")
    assert a_old.get("/api/v1/agent/jobs").json()["jobs"] == []
    assert "zu alt" in db.get_job(jid)["output"]                                 # statt „unbekannter Job-Typ“

    creds = enroll(client, "win01")
    w = TestClient(app)
    w.headers["Authorization"] = f"Bearer {creds['agent_token']}"
    rep = win_report("win01")
    rep["agent_version"] = "0.14.4-win"
    w.post("/api/v1/agent/report", json=rep)
    wid = creds["host_id"]
    hosts = api.get("/api/v1/package-catalog/search/hosts").json()
    assert next(h for h in hosts if h["id"] == wid)["manager"] == "winget"
    r = api.post("/api/v1/package-catalog/search", json={"host_id": wid, "query": "firefox"})
    assert r.status_code == 200, r.text
    jid = r.json()["job_id"]
    assert api.get(f"/api/v1/package-catalog/search/{jid}").json()["status"] == "pending"
    finish(w, "#syschecker-pkg-search 1 manager=winget query=firefox\n# 2 Pakete gefunden\n"
              "Mozilla.Firefox\t133.0\tMozilla Firefox\nMozilla.Firefox.ESR\t128.5.0\tMozilla Firefox ESR\n")
    res = api.get(f"/api/v1/package-catalog/search/{jid}").json()
    assert res["status"] == "success" and res["manager"] == "winget"
    assert res["items"][0] == {"name": "Mozilla.Firefox", "version": "133.0", "label": "Mozilla Firefox", "summary": "",
                               "in_catalog": False}
    r = api.post(f"/api/v1/package-catalog/search/{jid}/add", json={"names": ["Mozilla.Firefox"], "category": "Browser"})
    assert r.json()["added"] == ["Mozilla.Firefox"]
    prog = next(p for p in windows.programs(db) if p["package_id"] == "Mozilla.Firefox")
    assert prog["manager"] == "winget" and prog["label"] == "Mozilla Firefox" and prog["category"] == "Browser"
    assert "Mozilla.Firefox" not in [n for n in pkgcatalog.names(db)]                 # nicht im Linux-Katalog
    assert api.get("/api/v1/package-catalog/search/999999").status_code == 404
    assert api.post("/api/v1/package-catalog/search", json={"host_id": wid, "query": "a"}).status_code == 400


def test_failed_search_shows_output(app, client, web):
    hid, a = linux_host(app, client)
    jid = pkgsearch.start(app.state.db, hid, "nginx", "admin")
    job = a.get("/api/v1/agent/jobs").json()["jobs"][0]
    a.post(f"/api/v1/agent/jobs/{job['id']}", json={"status": "failed", "exit_code": 2,
                                                    "output": "Fehler: apt-cache search: E: kaputt"})
    page = web.get(f"/package-catalog/search/{jid}").text
    assert "Suche fehlgeschlagen" in page and "E: kaputt" in page
    assert web.get("/package-catalog/search/123456").status_code == 404


def test_cancelled_search(app, client, web):
    # Abgebrochene Suche: kein Warten mehr, kein „fehlgeschlagen“ oder „nichts gefunden“
    hid, _a = linux_host(app, client)
    jid = pkgsearch.start(app.state.db, hid, "nginx", "admin")
    assert web.post(f"/jobs/{jid}/cancel").status_code in (200, 303)
    page = web.get(f"/package-catalog/search/{jid}").text
    assert "Suche abgebrochen" in page and "pkgsearch-wait" not in page and "Suche fehlgeschlagen" not in page
