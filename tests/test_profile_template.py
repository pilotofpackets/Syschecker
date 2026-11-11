"""Profil an ein Proxmox-Template binden: Auswahl im Profil, Vorauswahl im Bauplan, Bauplan/API ohne Template."""

import shutil
import time

import pytest

from fake_pve import FakePve
from syschecker_server import hostplan, proxmox, vms
from syschecker_server.web_plans import profile_template
from test_plans import configure_pve


@pytest.fixture
def pve(tmp_path):
    if not shutil.which("openssl"):
        pytest.skip("openssl fehlt")
    f = FakePve(tmp_path)
    yield f
    f.close()


def test_profile_binds_template_and_plan_uses_it(app, web, api, pve):
    db = app.state.db
    configure_pve(web, pve)
    vms.sync_all(db)
    cid = proxmox.get_cluster(db)["id"]
    page = web.get("/profiles/ubuntu-24.04").text
    assert 'id="template"' in page and f'name="pve_template_{cid}"' in page
    assert "9000 – ubuntu-2404 (pve1) – passt zum Profil" in page       # Name passt zu Ubuntu 24.04
    # im Profil hinterlegen (Formular)
    r = web.post("/profiles/ubuntu-24.04", data={"os_id": "ubuntu", "os_version": "24.04",
                                                 f"pve_template_{cid}": "9000"}, follow_redirects=False)
    assert r.status_code == 303 and "gespeichert" in r.headers["location"]
    prof = db.get_profile("ubuntu-24.04")
    assert prof["install"]["pve_templates"] == {str(cid): 9000}
    assert hostplan.profile_template(prof, cid) == 9000 and hostplan.profile_template(prof, 999) == 0
    # API: liefert die Bindung, unbekannte Umgebung oder kaputte VMID abgelehnt
    got = api.get("/api/v1/profiles/ubuntu-24.04").json()
    assert got["install"]["pve_templates"] == {str(cid): 9000}
    bad = dict(got, install=dict(got["install"], pve_templates={"999": 9000}))
    r = api.put("/api/v1/profiles/ubuntu-24.04", json=bad)
    assert r.status_code == 400 and "Umgebung 999 existiert nicht" in r.json()["detail"]
    bad["install"]["pve_templates"] = {str(cid): "abc"}
    assert api.put("/api/v1/profiles/ubuntu-24.04", json=bad).status_code == 400
    # Bauplan-Formular: Vorauswahl aus dem Profil (Daten für das Skript)
    form = web.get("/plans/new").text
    assert f'"templates": {{"{cid}": 9000}}' in form and 'id="tplprof"' in form
    # Vorauswahl auf dem Server: nur Proxmox-VM ohne eigenes Template
    raw = {"method": "proxmox", "profile": "ubuntu-24.04", "proxmox": {"template": "", "cluster": None}}
    profile_template(db, raw)
    assert raw["proxmox"]["template"] == 9000
    raw = {"method": "proxmox", "profile": "ubuntu-24.04", "proxmox": {"template": "9001"}}
    profile_template(db, raw)
    assert raw["proxmox"]["template"] == "9001"                           # selbst gewählt bleibt
    raw = {"method": "agent", "profile": "ubuntu-24.04", "proxmox": {"template": ""}}
    profile_template(db, raw)
    assert raw["proxmox"]["template"] == ""
    # API-Bauplan ohne Template baut aus dem Profil-Template
    r = api.post("/api/v1/plans", json={"hostname": "app26", "method": "proxmox", "profile": "ubuntu-24.04",
                                        "network": {"ipv4": {"mode": "dhcp"}}, "proxmox": {"node": "pve1"}})
    assert r.status_code == 200, r.text
    pid = r.json()["plan_id"]
    assert db.get_plan(pid)["plan"]["proxmox"]["template"] == 9000
    for _ in range(100):
        if db.get_plan(pid)["status"] in ("installiert", "fehler"):
            break
        time.sleep(0.1)
    # Umgebung gelöscht -> Bindung weg
    proxmox.delete_cluster(db, cid)
    assert db.get_profile("ubuntu-24.04")["install"]["pve_templates"] == {}


def test_without_binding_template_still_required(app, web, api, pve):
    configure_pve(web, pve)
    r = api.post("/api/v1/plans", json={"hostname": "app27", "method": "proxmox", "profile": "ubuntu-24.04",
                                        "network": {"ipv4": {"mode": "dhcp"}}, "proxmox": {"node": "pve1"}})
    assert r.status_code == 400 and "Template" in r.json()["detail"]
