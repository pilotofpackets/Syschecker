"""REST-API Proxmox: Umgebungen, Sicherheitsnetz, VM-Inventar, Snapshots, Backup, VM-Vorlagen (gegen FakePve)."""

import shutil
import time

import pytest
from fastapi.testclient import TestClient

from fake_pve import FakePve
from syschecker_server import proxmox, vms
from test_plans import configure_pve
from test_users import make_user


@pytest.fixture
def pve(tmp_path, web):
    if not shutil.which("openssl"):
        pytest.skip("openssl fehlt")
    f = FakePve(tmp_path)
    configure_pve(web, f)
    yield f
    f.close()


def bearer(app, token):
    c = TestClient(app)
    c.headers["Authorization"] = f"Bearer {token}"
    return c


def personal(app, web, name, role):
    make_user(web, name, role)
    return bearer(app, app.state.db.create_api_token(name, "test", role, int(time.time()) + 3600))


def audits(db, action):
    return [r["detail"] for r in db.query("SELECT detail FROM audit_log WHERE action = ?", (action,))]


def cid_of(app):
    return proxmox.list_clusters(app.state.db)[0]["id"]


def test_clusters_crud_and_secret_masking(app, api, web, pve):
    db = app.state.db
    rows = api.get("/api/v1/proxmox/clusters").json()
    assert len(rows) == 1 and rows[0]["name"] == "Standort A"
    assert rows[0]["token_secret_set"] is True and rows[0]["configured"] is True
    assert "token_secret" not in rows[0] and "geheim" not in api.get("/api/v1/proxmox/clusters").text
    cid = rows[0]["id"]
    one = api.get(f"/api/v1/proxmox/clusters/{cid}").json()
    assert len(one["fingerprint"].split(":")) == 32 and "geheim" not in str(one)
    assert api.get("/api/v1/proxmox/clusters/999").status_code == 404

    # Anlegen: gleiche Prüfungen wie im Formular
    assert api.post("/api/v1/proxmox/clusters", json={"name": "B", "url": "http://pve:8006"}).status_code == 400
    assert api.post("/api/v1/proxmox/clusters", json={"name": "B", "token_id": "falsch"}).status_code == 400
    assert api.post("/api/v1/proxmox/clusters", json={"name": "a/b"}).status_code == 400
    assert api.post("/api/v1/proxmox/clusters", json={"name": "Standort A"}).status_code == 409
    r = api.post("/api/v1/proxmox/clusters", json={"name": "Standort B", "url": pve.url,
                                                   "token_id": "root@pam!syschecker", "token_secret": "geheim",
                                                   "node": "pve1", "fingerprint": "aa:bb", "tls_mode": "quatsch"})
    assert r.status_code == 201, r.text
    b = r.json()
    assert b["fingerprint"] == "AA:BB" and b["tls_mode"] == "fingerprint" and "token_secret" not in b
    # Fingerprint abrufen; Secret bleibt bei Teil-Update erhalten, Name auch
    r = api.put(f"/api/v1/proxmox/clusters/{b['id']}", json={"fetch_fingerprint": True, "token_secret": ""})
    assert r.status_code == 200, r.text
    assert len(r.json()["fingerprint"].split(":")) == 32 and r.json()["name"] == "Standort B"
    assert proxmox.get_cluster(db, b["id"])["token_secret"] == "geheim"
    t = api.post(f"/api/v1/proxmox/clusters/{b['id']}/test").json()
    assert t["ok"] is True and t["version"] == "8.2.4" and "pve1" in t["nodes"] and "vmbr1" in t["bridges"]
    bad = api.put(f"/api/v1/proxmox/clusters/{b['id']}", json={"url": "https://127.0.0.1:1",
                                                                "fetch_fingerprint": True})
    assert bad.status_code == 502 and "Fingerprint nicht abrufbar" in bad.json()["detail"]
    assert api.put(f"/api/v1/proxmox/clusters/{b['id']}", json={"name": "Standort A"}).status_code == 409
    ch = api.get(f"/api/v1/proxmox/choices?cluster={b['id']}").json()
    assert ch["default_node"] == "pve1" and any(t["vmid"] == 9000 for t in ch["templates"])
    assert "#cloud-config" in api.get("/api/v1/proxmox/firstboot-snippet").json()["snippet"]
    assert api.delete(f"/api/v1/proxmox/clusters/{b['id']}").json()["deleted"] is True
    assert api.delete(f"/api/v1/proxmox/clusters/{b['id']}").status_code == 404
    assert audits(db, "proxmox.delete") == ["Standort B"] and audits(db, "proxmox.config")

    # Nur Admins
    o = personal(app, web, "otto", "operator")
    assert o.get("/api/v1/proxmox/clusters").status_code == 403
    assert o.post("/api/v1/proxmox/clusters", json={"name": "X"}).status_code == 403
    assert o.get("/api/v1/proxmox/safety").status_code == 403
    assert o.get("/api/v1/proxmox/choices").status_code == 200


def test_safety_settings(app, api):
    cfg = api.get("/api/v1/proxmox/safety").json()
    assert cfg["snapshot"] is True and cfg["keep"] == 3 and "block" in cfg["on_error_choices"]
    r = api.put("/api/v1/proxmox/safety", json={"keep": 50, "on_error": "continue", "backup_rebuild": False})
    assert r.status_code == 200 and r.json() == {"snapshot": True, "keep": 20, "max_days": 14, "on_error": "continue",
                                                 "backup_rebuild": False, "guard": True, "guard_rollback": True,
                                                 "guard_wait": 180}
    r = api.put("/api/v1/proxmox/safety", json={"guard_rollback": False, "guard_wait": 5000})
    assert r.json()["guard_rollback"] is False and r.json()["guard_wait"] == 900 and r.json()["guard"] is True
    assert api.get("/api/v1/proxmox/safety").json()["backup_rebuild"] is False
    assert api.put("/api/v1/proxmox/safety", json={"on_error": "egal"}).status_code == 400
    assert api.put("/api/v1/proxmox/safety", json={"keep": "viele"}).status_code == 422
    assert app.state.db.query("SELECT 1 FROM audit_log WHERE action = 'proxmox.safety'")


def test_inventory_sync_detail_ip_guest(app, api, web, pve):
    db = app.state.db
    r = api.post("/api/v1/proxmox/sync")
    assert r.status_code == 200 and r.json()["clusters"] == {"Standort A": {"ok": True, "vms": 1, "templates": 1}}
    assert api.get("/api/v1/proxmox/sync").json()["errors"] == {}
    rows = api.get("/api/v1/proxmox/vms").json()
    assert {v["vmid"] for v in rows} == {100, 9000}
    assert [v["vmid"] for v in api.get("/api/v1/proxmox/vms?template=false").json()] == [100]
    assert [v["vmid"] for v in api.get("/api/v1/proxmox/vms?q=fremd").json()] == [100]
    assert api.get("/api/v1/proxmox/vms?status=stopped").json()[0]["vmid"] == 9000
    cid = cid_of(app)
    vm = api.get(f"/api/v1/proxmox/vms/{cid}/100").json()
    assert vm["status"] == "running" and vm["macs"] == ["bc:24:11:aa:00:64"] and vm["template"] is False
    assert vm["snapshots"][0]["name"] == "vor-update" and vm["snapshots"][0]["auto"] is False
    assert vm["backups"][0]["storage"] == "pbs" and vm["guest"] is None and vm["host"] is None
    assert "ostype" in vm and "cputype" in vm and "ping_ms" in vm and vm["actions"] == list(vms.ACTIONS)
    assert api.get(f"/api/v1/proxmox/vms/{cid}/555").status_code == 404

    # Ping-IP
    assert api.put(f"/api/v1/proxmox/vms/{cid}/100/ip", json={"ip": "10.0.0.300"}).status_code == 400
    assert api.put(f"/api/v1/proxmox/vms/{cid}/555/ip", json={"ip": "10.0.0.9"}).status_code == 404
    assert api.put(f"/api/v1/proxmox/vms/{cid}/100/ip", json={"ip": " 10.0.0.9 "}).json() == {"ip_manual": "10.0.0.9"}
    vm = api.get(f"/api/v1/proxmox/vms/{cid}/100").json()
    assert vm["ip_manual"] == "10.0.0.9" and vm["ip"] == "10.0.0.9"

    # Guest-Agent
    r = api.post(f"/api/v1/proxmox/vms/{cid}/100/guest")
    assert r.status_code in (409, 502)              # kein Guest-Agent in der VM
    pve.guest[100] = {"get-osinfo": {"pretty-name": "Debian 12"}, "get-host-name": {"host-name": "fremd01"},
                      "network-get-interfaces": [{"name": "eth0", "ip-addresses": [
                          {"ip-address-type": "ipv4", "ip-address": "10.0.0.77", "prefix": 24}]}]}
    r = api.post(f"/api/v1/proxmox/vms/{cid}/100/guest")
    assert r.status_code == 200, r.text
    vm = api.get(f"/api/v1/proxmox/vms/{cid}/100").json()
    assert isinstance(vm["guest"], dict) and vm["ip_guest"] == "10.0.0.77"

    # Betrachter: lesen ja, abgleichen nein
    v = personal(app, web, "vera", "viewer")
    assert v.get("/api/v1/proxmox/vms").status_code == 200
    assert v.post("/api/v1/proxmox/sync").status_code == 403
    assert v.put(f"/api/v1/proxmox/vms/{cid}/100/ip", json={"ip": ""}).status_code == 403
    assert audits(db, "vm.ip") == [f"{cid}/100 10.0.0.9"]


def test_actions_snapshots_delete(app, api, web, pve):
    db = app.state.db
    vms.sync_all(db, details=True)
    cid = cid_of(app)
    base = f"/api/v1/proxmox/vms/{cid}/100"
    assert api.post(base + "/actions", json={"action": "explode"}).status_code == 400
    assert api.post(f"/api/v1/proxmox/vms/{cid}/9000/actions", json={"action": "start"}).status_code == 409
    r = api.post(base + "/actions", json={"action": "shutdown"})
    assert r.status_code == 200 and pve.vms[100]["status"] == "stopped" and r.json()["upid"]
    api.post(base + "/actions", json={"action": "start"})
    assert pve.vms[100]["status"] == "running"

    # Snapshots
    assert api.post(base + "/snapshots", json={"name": "1; rm"}).status_code == 400
    assert api.post(base + "/snapshots", json={"name": "vor-update"}).status_code == 409
    assert api.post(f"/api/v1/proxmox/vms/{cid}/9000/snapshots", json={"name": "abc"}).status_code == 404
    r = api.post(base + "/snapshots", json={"name": "vor-umbau", "description": "Test", "vmstate": True})
    assert r.status_code == 201 and "vor-umbau" in [s["name"] for s in r.json()["snapshots"]]
    form = next(f for m, p, f in pve.calls if p == "/nodes/pve1/qemu/100/snapshot" and m == "POST")
    assert form["vmstate"] == "1" and form["description"] == "Test"
    assert api.post(base + "/snapshots/vor-update/rollback", json={"confirm_name": "falsch"}).status_code == 400
    assert api.post(base + "/snapshots/gibtsnicht/rollback", json={"confirm_name": "fremd01"}).status_code == 404
    assert pve.rolled_back == []
    r = api.post(base + "/snapshots/vor-update/rollback", json={"confirm_name": "fremd01", "start": True})
    assert r.status_code == 200 and pve.rolled_back == [(100, "vor-update", "1")]

    # Operator: erstellen ja, löschen/zurücksetzen nein (auch mit persönlichem Token)
    o = personal(app, web, "otto", "operator")
    assert o.post(base + "/snapshots", json={"name": "otto-test"}).status_code == 201
    assert o.delete(base + "/snapshots/otto-test").status_code == 403
    assert o.post(base + "/snapshots/vor-update/rollback", json={"confirm_name": "fremd01"}).status_code == 403
    assert o.delete(base + "?confirm_name=fremd01").status_code == 403
    assert api.delete(base + "/snapshots/otto-test").status_code == 200
    assert "otto-test" not in [s["name"] for s in vms.get_vm(db, cid, 100)["snapshots"]]
    assert api.delete(base + "/snapshots/otto-test").status_code == 404
    assert audits(db, "vm.snapshot.create") and audits(db, "vm.snapshot.delete") and audits(db, "vm.snapshot.rollback")

    # Host-Gruppen: Operator mit Gruppe darf fremde VM nicht steuern
    web.post("/groups", data={"name": "Team A", "tags": "team-a"})
    web.post("/users/otto", data={"role": "operator", "groups_set": "1", "host_groups": ["Team A"]})
    assert o.post(base + "/actions", json={"action": "stop"}).status_code == 403
    assert o.post(base + "/snapshots", json={"name": "otto-zwei"}).status_code == 403
    assert o.put(base + "/auto-start", json={"enabled": True}).status_code == 403
    assert o.put(base + "/adopted", json={"adopted": True}).status_code == 403
    assert o.put(base + "/ip", json={"ip": "10.0.0.1"}).status_code == 403
    vm = vms.get_vm(db, cid, 100)
    assert not vm["auto_start"] and not vm["ip_manual"]

    # Löschen nur mit Namen; laufende VM wird erst gestoppt
    assert api.delete(base + "?confirm_name=falsch").status_code == 400 and 100 in pve.vms
    assert api.delete(f"/api/v1/proxmox/vms/{cid}/9000?confirm_name=ubuntu-2404").status_code == 409
    r = api.delete(base + "?confirm_name=fremd01")
    assert r.status_code == 200 and r.json()["deleted"] is True
    assert 100 not in pve.vms and vms.get_vm(db, cid, 100) is None
    assert ("POST", "/nodes/pve1/qemu/100/status/stop", {}) in pve.calls
    assert api.get(base).status_code == 404
    assert audits(db, "vm.delete") == ["Standort A/100 fremd01"]


def test_backup_now(app, api, pve):
    db = app.state.db
    vms.sync_all(db, details=True)
    cid = cid_of(app)
    base = f"/api/v1/proxmox/vms/{cid}/100"
    assert api.post(f"/api/v1/proxmox/vms/{cid}/9000/backup").status_code == 409
    r = api.post(base + "/backup", json={"notes": "vor Umbau"})
    assert r.status_code == 202 and r.json()["state"] in ("running", "ok")
    for _ in range(100):
        job = api.get(base).json()["backup_job"]
        if job["state"] != "running":
            break
        time.sleep(0.05)
    assert job["state"] == "ok" and job["storage"] == "pbs", job
    dump = next(f for m, p, f in pve.calls if p == "/nodes/pve1/vzdump")
    assert dump["vmid"] == "100" and dump["notes-template"] == "vor Umbau"
    assert any(b["volid"] == "pbs:backup/vm/100/new" for b in api.get(base).json()["backups"])
    pve.fail.add("vzdump")
    api.post(base + "/backup")
    for _ in range(100):
        job = api.get(base).json()["backup_job"]
        if job["state"] != "running":
            break
        time.sleep(0.05)
    assert job["state"] == "failed" and job["error"]
    assert len(audits(db, "vm.backup")) == 2


def test_backup_now_state_shared(app, api, pve):
    """Stand und Sperre liegen in der Datenbank: ein anderer Prozess (Server hinter dem Load Balancer) sieht die
    laufende Sicherung und startet keine zweite; stirbt der ausführende Prozess, gilt sie als abgebrochen."""
    import json
    from syschecker_server import runlock
    db = app.state.db
    vms.sync_all(db, details=True)
    cid = cid_of(app)
    base = f"/api/v1/proxmox/vms/{cid}/100"
    assert runlock.acquire(db, f"vmbackup:{cid}:100")          # läuft „woanders“
    db.set_setting(f"vm_backup_api:{cid}:100", json.dumps({"state": "running", "started_at": 1, "by": "b"}))
    assert api.post(base + "/backup").status_code == 409
    assert api.get(base).json()["backup_job"]["state"] == "running"
    runlock.release(db, f"vmbackup:{cid}:100")                  # Prozess weg, Sperre frei
    job = api.get(base).json()["backup_job"]
    assert job["state"] == "failed" and "neu gestartet" in job["error"]
    assert api.post(base + "/backup").status_code == 202


def test_rebuild_requires_plan_and_name(app, api, pve):
    db = app.state.db
    vms.sync_all(db, details=True)
    cid = cid_of(app)
    r = api.post(f"/api/v1/proxmox/vms/{cid}/100/rebuild", json={"confirm_name": "fremd01"})
    assert r.status_code == 409 and "Bauplan" in r.json()["detail"]
    # VM mit Bauplan: falscher Name -> 400, nichts passiert
    pid = db.save_plan({"hostname": "app01", "method": "proxmox", "proxmox": {"cluster": cid, "vmid": 100}}, "admin")
    vms.link(db)
    assert vms.get_vm(db, cid, 100)["plan_id"] == pid
    r = api.post(f"/api/v1/proxmox/vms/{cid}/100/rebuild", json={"confirm_name": "falsch"})
    assert r.status_code == 400 and 100 in pve.vms
    proxmox.claim_build(db, pid)                  # läuft schon -> 409
    try:
        r = api.post(f"/api/v1/proxmox/vms/{cid}/100/rebuild", json={"confirm_name": "fremd01", "backup": False})
        assert r.status_code == 409
    finally:
        proxmox.release_build(db, pid)


def test_vm_templates_crud(app, api, web, pve):
    db = app.state.db
    cid = cid_of(app)
    body = {"name": "ubuntu-klein", "title": "Ubuntu klein", "cluster": cid, "template": 9000, "cores": 2,
            "memory": 2048, "disk": "20g", "vlans": "30, 40-41", "packages": ["htop", "htop", ""]}
    assert api.post("/api/v1/proxmox/vm-templates", json=dict(body, name="Gross!")).status_code == 400
    assert api.post("/api/v1/proxmox/vm-templates", json=dict(body, cluster=999)).status_code == 400
    assert api.post("/api/v1/proxmox/vm-templates", json=dict(body, cores=64)).status_code == 400
    r = api.post("/api/v1/proxmox/vm-templates", json=body)
    assert r.status_code == 201, r.text
    tpl = r.json()
    assert tpl["disk"] == "20G" and tpl["vlans"] == "30,40-41" and tpl["packages"] == ["htop"] and tpl["enabled"] == 1
    assert api.post("/api/v1/proxmox/vm-templates", json=body).status_code == 409
    r = api.put(f"/api/v1/proxmox/vm-templates/{tpl['id']}", json={"enabled": False, "cores": 4})
    assert r.status_code == 200, r.text
    assert r.json()["enabled"] == 0 and r.json()["cores"] == 4 and r.json()["packages"] == ["htop"]
    assert api.get(f"/api/v1/proxmox/vm-templates/{tpl['id']}").json()["title"] == "Ubuntu klein"
    assert [t["name"] for t in api.get("/api/v1/proxmox/vm-templates").json()] == ["ubuntu-klein"]
    assert api.get("/api/v1/vm-templates").json() == []                # abgeschaltet -> nicht bestellbar
    o = personal(app, web, "otto", "operator")
    assert o.get("/api/v1/proxmox/vm-templates").status_code == 200
    assert o.put(f"/api/v1/proxmox/vm-templates/{tpl['id']}", json={"cores": 1}).status_code == 403
    assert o.delete(f"/api/v1/proxmox/vm-templates/{tpl['id']}").status_code == 403
    assert api.delete(f"/api/v1/proxmox/vm-templates/{tpl['id']}").json()["deleted"] is True
    assert api.get(f"/api/v1/proxmox/vm-templates/{tpl['id']}").status_code == 404
    assert audits(db, "vm_template.save") == ["ubuntu-klein", "ubuntu-klein"]
    assert audits(db, "vm_template.delete") == [str(tpl["id"])]


def test_rebuild_happy_path(app, api, web, pve):
    from test_plans import plan_form
    db = app.state.db
    r = web.post("/plans", data=plan_form(method="proxmox", hostname="app01", px_node="pve1", px_template="9000"),
                 follow_redirects=False)
    pid = int(r.headers["location"].split("/")[2].split("?")[0])
    for _ in range(100):
        if db.get_plan(pid)["status"] == "installiert":
            break
        time.sleep(0.1)
    vms.sync_all(db, details=True)
    cid = cid_of(app)
    r = api.post(f"/api/v1/proxmox/vms/{cid}/123/rebuild", json={"confirm_name": "app01"})
    assert r.status_code == 202 and r.json() == {"plan_id": pid, "state": "creating", "backup": True}
    for _ in range(150):
        row = db.get_plan(pid)
        if row["status"] == "installiert" and row["plan"]["proxmox"].get("vmid") == 124:
            break
        time.sleep(0.1)
    assert 123 not in pve.vms and 124 in pve.vms, db.get_plan(pid)["log"]
    assert any(p == "/nodes/pve1/vzdump" for m, p, f in pve.calls)          # Sicherheitsnetz: vorher gesichert
    assert audits(db, "vm.rebuild") == ["Standort A/123 app01"]


def test_backup_now_finished_between_read_and_lock_check(app, api, pve, monkeypatch):
    """Wird die Sicherung genau zwischen dem Lesen des Stands und der Prüfung der Sperre fertig, bleibt ihr Ergebnis
    stehen – nicht „abgebrochen, neu gestartet“."""
    import json
    from syschecker_server import api_proxmox, runlock
    db = app.state.db
    vms.sync_all(db, details=True)
    cid = cid_of(app)
    setting = f"vm_backup_api:{cid}:100"
    db.set_setting(setting, json.dumps({"state": "running", "started_at": 5, "by": "b"}))

    def finished_meanwhile(db_, name):
        db.set_setting(setting, json.dumps({"state": "ok", "started_at": 5, "by": "b", "storage": "pbs"}))
        return False
    monkeypatch.setattr(runlock, "held", finished_meanwhile)
    job = api_proxmox._api_backup_job(db, cid, 100)
    assert job["state"] == "ok" and job["storage"] == "pbs"
    assert json.loads(db.get_setting(setting))["state"] == "ok"
