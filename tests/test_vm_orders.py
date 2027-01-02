"""VM-Vorlagen, Bestell-API und Maschinen ohne Agent (gegen nachgebaute Proxmox-API)."""

import base64
import re
import shutil
import subprocess
import time

import pytest
from fastapi.testclient import TestClient

from fake_pve import FakePve
from syschecker_server import catalog, proxmox, vms
from test_plans import KEY, configure_pve
from test_users import login, make_user


@pytest.fixture
def setup(tmp_path, app, web):
    if not shutil.which("openssl"):
        pytest.skip("openssl fehlt")
    pve = FakePve(tmp_path)
    configure_pve(web, pve)
    cid = proxmox.list_clusters(app.state.db)[0]["id"]
    r = web.post("/vm-templates", data={"name": "ubuntu-klein", "title": "Ubuntu klein", "cluster": str(cid),
                                        "node": "pve1", "template": "9000", "cores": "2", "memory": "2048",
                                        "disk": "20G", "max_cores": "4", "max_memory": "8192", "max_disk": "100",
                                        "managed": "both", "profile": "ubuntu-24.04", "vlans": "30,40-49"},
                 follow_redirects=False)
    assert "msg=" in r.headers["location"], r.headers["location"]
    make_user(web, "portal", "operator")
    portal = login(app, "portal", "langes-passwort-1")
    token = re.search(r"(sc_[A-Za-z0-9_\-]+)",
                      portal.post("/account/tokens", data={"name": "Bestellportal", "role": "operator",
                                                           "days": "30"}).text).group(1)
    api = TestClient(app)
    api.headers["Authorization"] = f"Bearer {token}"
    yield pve, api, cid
    pve.close()



def order(api, **kw):
    body = {"template": "ubuntu-klein", "hostname": "kunde01", "managed": False, "reference": "BEST-4711",
            "network": {"ipv4": {"mode": "static", "address": "10.0.30.10/24", "gateway": "10.0.30.1"},
                        "dns": ["10.0.30.53"], "vlan": 30},
            "users": [{"name": "kunde", "ssh_keys": [KEY], "sudo": True}], "packages": ["htop"]}
    body.update(kw)
    return api.post("/api/v1/vms", json=body)


def wait_state(api, vid, states, n=100):
    for _ in range(n):
        d = api.get(f"/api/v1/vms/{vid}").json()
        if d["state"] in states:
            return d
        time.sleep(0.1)
    return d


def test_catalog_and_validation(app, web, setup):
    pve, api, cid = setup
    t = api.get("/api/v1/vm-templates").json()
    assert t == [{"name": "ubuntu-klein", "title": "Ubuntu klein", "description": "", "cores": 2, "memory": 2048,
                  "disk": "20G", "max_cores": 4, "max_memory": 8192, "max_disk": 100, "managed": "both",
                  "vlans": "30,40-49"}]
    assert "ubuntu-klein" in web.get("/vm-templates").text
    assert order(api, cores=16).status_code == 422                 # über der Grenze
    assert order(api, template="gibtsnicht").status_code == 404
    assert order(api, hostname="Kein Name!").status_code == 422
    r = web.post("/vm-templates", data={"name": "X Y", "cluster": str(cid), "template": "9000"}, follow_redirects=False)
    assert "err=" in r.headers["location"]
    v = TestClient(app)
    v.headers["Authorization"] = "Bearer sc_ungueltig"
    assert v.get("/api/v1/vm-templates").status_code == 401


def test_unmanaged_order_lifecycle(app, client, web, setup, tmp_path):
    pve, api, cid = setup
    db = app.state.db
    r = order(api)
    assert r.status_code == 201, r.text
    vid = r.json()["id"]
    assert r.json()["managed"] is False and r.json()["reference"] == "BEST-4711"
    assert order(api).status_code == 409                          # Hostname vergeben
    d = wait_state(api, vid, ("booting", "failed"))
    assert d["state"] == "booting", d["log"]
    assert pve.vm_config["net0"].endswith("tag=30") and pve.vm_config["ipconfig0"].startswith("ip=10.0.30.10/24")
    # die VM holt sich beim ersten Start das Skript – ohne Agent
    plan_token = db.get_plan(vid)["enroll_token"]
    serial = pve.vm_config["smbios1"].split("serial=")[1].split(",")[0]
    assert base64.b64decode(serial).decode() == plan_token
    script = client.get(f"/install.sh?token={plan_token}").text
    assert "Grundinstallation OHNE Agent" in script and "syschecker_agent.py" not in script
    assert "useradd -m -s /bin/bash kunde" in script and "htop" in script and "hostnamectl set-hostname kunde01" in script
    f = tmp_path / "base.sh"
    f.write_text(script)
    assert subprocess.run(["sh", "-n", str(f)]).returncode == 0
    # Ergebnis melden -> fertig, Token verbraucht
    r = client.post(f"/provision/{plan_token}/base-done?status=ok", content=b">> Hostname\n>> fertig: ok\n")
    assert r.status_code == 200
    assert client.post(f"/provision/{plan_token}/base-done?status=ok", content=b"x").status_code == 403
    assert client.post("/api/v1/agent/enroll", json={"enroll_token": plan_token, "machine_id": "m",
                                                     "hostname": "kunde01"}).status_code == 403
    vms.sync_all(db, details=True)
    d = api.get(f"/api/v1/vms/{vid}").json()
    assert d["state"] == "ready" and d["host"] is None and d["proxmox"]["status"] == "running"
    assert "fertig: ok" in "\n".join(d["log"])
    assert api.get("/api/v1/vms?reference=BEST-4711").json()[0]["id"] == vid
    assert "ohne Agent" in web.get("/vms").text
    # steuern
    d = api.post(f"/api/v1/vms/{vid}/actions", json={"action": "shutdown"}).json()
    assert pve.vms[123]["status"] == "stopped"
    assert api.post(f"/api/v1/vms/{vid}/actions", json={"action": "format"}).status_code == 422
    # Operator mit Hostgruppe: fremde VM nicht, die eigene Bestellung schon
    from test_api_schedules import token_client
    o = token_client(app, "grete", "operator", "Gibtsnicht")
    assert o.post(f"/api/v1/vms/{vid}/actions", json={"action": "stop"}).status_code == 403
    db = app.state.db
    owner = db.one("SELECT created_by FROM host_plans WHERE id = ?", (vid,))["created_by"]
    db.execute("UPDATE host_plans SET created_by = 'grete' WHERE id = ?", (vid,))
    assert o.post(f"/api/v1/vms/{vid}/actions", json={"action": "start"}).status_code == 200
    db.execute("UPDATE host_plans SET created_by = ? WHERE id = ?", (owner, vid))
    # ein anderer Operator darf nicht löschen, der Besteller schon
    make_user(web, "otto", "operator")
    o = login(app, "otto", "langes-passwort-1")
    assert o.delete(f"/api/v1/vms/{vid}").status_code == 403
    d = api.delete(f"/api/v1/vms/{vid}").json()
    assert d["state"] == "deleted" and 123 not in pve.vms


def test_managed_order_becomes_host(app, client, setup):
    pve, api, cid = setup
    db = app.state.db
    r = order(api, hostname="app07", managed=True, network={})
    vid = r.json()["id"]
    wait_state(api, vid, ("booting",))
    token = db.get_plan(vid)["enroll_token"]
    assert "syschecker_agent.py" in client.get(f"/install.sh?token={token}").text
    creds = client.post("/api/v1/agent/enroll", json={"enroll_token": token, "machine_id": "app07-mid",
                                                      "hostname": "app07"}).json()
    d = api.get(f"/api/v1/vms/{vid}").json()
    assert d["state"] == "ready" and d["host"]["id"] == creds["host_id"] and d["managed"] is True
    # neu aufsetzen über die API (Besteller)
    api.post(f"/api/v1/vms/{vid}/rebuild")
    for _ in range(150):
        row = db.get_plan(vid)
        if row["plan"]["proxmox"].get("vmid") == 124 and row["status"] == "installiert":
            break
        time.sleep(0.1)
    assert 123 not in pve.vms and 124 in pve.vms and db.get_host(creds["host_id"]) is None


def test_template_restricts_agent_mode(app, setup):
    pve, api, cid = setup
    db = app.state.db
    tpl = catalog.get_template(db, "ubuntu-klein")
    db.execute("UPDATE vm_templates SET config_json = json_set(config_json, '$.managed', 'managed') WHERE id = ?",
               (tpl["id"],))
    r = order(api, hostname="x1", managed=False)
    assert r.status_code == 422 and "nur Maschinen mit Agent" in r.text


def test_vm_templates_page_cards_and_edit_sections(web, app, setup):
    """Übersicht als Karten mit Größen, Bearbeiten als eigene Seite mit Abschnitten und Speichern-Leiste."""
    tid = catalog.get_template(app.state.db, "ubuntu-klein")["id"]
    web.post("/vm-templates", data={"id": str(tid), "name": "ubuntu-klein", "title": "Ubuntu klein",
                                    "cluster": str(proxmox.list_clusters(app.state.db)[0]["id"]),
                                    "template": "9000", "cores": "2", "memory": "2048", "disk": "20G",
                                    "max_cores": "4", "max_memory": "8192", "max_disk": "100", "enabled": "0"})
    page = web.get("/vm-templates").text
    assert 'class="vt-card off"' in page and "pausiert" in page and "bis 8 GB" in page and "bis 100 GB" in page
    edit = web.get(f"/vm-templates?edit={tid}").text
    assert 'id="v-groesse"' in edit and 'id="dlg-vt"' in edit and 'class="form-actions"' in edit and 'formaction="/vm-templates/%d/delete"' % tid in edit
    assert 'name="enabled" value="0" checked' in edit and "id=\"dlg-vt\"" in edit
