"""Proxmox-Cluster mit mehreren Nodes: Ausweich-Adressen, Klonen über Nodes, Backups auf gemeinsamem Storage,
VM nach Migration (gegen nachgebaute Proxmox-API)."""

import shutil
import time

import pytest

from fake_pve import FakePve
from syschecker_server import proxmox, vms
from test_plans import configure_pve, plan_form

DEAD = "https://127.0.0.1:1"          # Verbindung wird sofort abgelehnt


@pytest.fixture
def pve(tmp_path):
    if not shutil.which("openssl"):
        pytest.skip("openssl fehlt")
    f = FakePve(tmp_path)
    f.nodes = ["pve1", "pve2"]
    yield f
    f.close()


def _build(web, app, **kw) -> dict:
    r = web.post("/plans", data=plan_form(method="proxmox", px_template="9000", **kw), follow_redirects=False)
    pid = int(r.headers["location"].split("/")[2].split("?")[0])
    for _ in range(100):
        if app.state.db.get_plan(pid)["status"] in ("installiert", "fehlgeschlagen"):
            break
        time.sleep(0.1)
    return app.state.db.get_plan(pid)


def test_fallback_node_address(web, pve, app):
    proxmox._preferred.clear()
    r = web.post("/settings/proxmox", data={"name": "Cluster", "url": DEAD, "fallback_urls": f"{pve.url}\n",
                                           "token_id": "root@pam!syschecker", "token_secret": "geheim",
                                           "tls_mode": "fingerprint", "node": "pve1", "fetch_fingerprint": "1"})
    assert "nicht von allen Node-Adressen ein Fingerprint" in r.text and "127.0.0.1:1" in r.text
    assert "verbunden" in r.text and "nicht erreichbar" in r.text            # Test zeigt jede Adresse einzeln
    cfg = proxmox.list_clusters(app.state.db)[0]
    assert cfg["fallback_urls"] == pve.url and len(cfg["fingerprint"].split(":")) == 32
    assert proxmox.ProxmoxClient(cfg).version()["version"] == "8.2.4"       # erster Node aus -> zweiter
    assert proxmox._preferred[f"{cfg['id']}|{DEAD}"] == pve.url             # nächstes Mal gleich der zweite
    st = proxmox.endpoint_status(cfg)
    assert [e["ok"] for e in st] == [False, True] and "nicht erreichbar" in st[0]["error"]
    # alle aus -> Meldung nennt jede Adresse
    with pytest.raises(proxmox.ProxmoxError, match="Keine Node-Adresse erreichbar.*127.0.0.1:2"):
        proxmox.ProxmoxClient(dict(cfg, id=None, fallback_urls="https://127.0.0.1:2")).version()
    # mehrere Fingerprints: einer davon muss passen; kein passender -> abgelehnt, nichts gesendet
    other = "AB:" * 31 + "AB"
    assert proxmox.ProxmoxClient(dict(cfg, id=None, url=pve.url, fallback_urls="",
                                      fingerprint=f"{other}\n{cfg['fingerprint']}")).version()
    with pytest.raises(proxmox.ProxmoxError, match="Fingerprint"):
        proxmox.ProxmoxClient(dict(cfg, id=None, url=pve.url, fallback_urls="", fingerprint=other)).version()
    # ungültige Ausweich-Adresse
    r = web.post("/settings/proxmox", data={"name": "Cluster", "cluster_id": str(cfg["id"]), "url": pve.url,
                                           "fallback_urls": "pve2:8006", "token_id": "root@pam!syschecker"},
                 follow_redirects=False)
    assert "err=" in r.headers["location"]


def test_api_fallback_urls(api, pve):
    r = api.post("/api/v1/proxmox/clusters", json={"name": "Cluster", "url": DEAD, "fallback_urls": pve.url,
                                                   "token_id": "root@pam!syschecker", "token_secret": "geheim",
                                                   "fetch_fingerprint": True})
    assert r.status_code == 201, r.text
    body = r.json()
    assert body["fallback_urls"] == pve.url and body["fingerprint_errors"][0].startswith(DEAD)
    t = api.post(f"/api/v1/proxmox/clusters/{body['id']}/test").json()
    assert t["ok"] and [e["ok"] for e in t["endpoints"]] == [False, True]


def test_template_on_other_node(web, pve, app):
    configure_pve(web, pve)
    assert "9000 – ubuntu-2404 (pve1)" in web.get("/plans/new").text       # Templates mit ihrem Node
    # Template nur auf pve1, lokaler Storage -> klare Meldung, keine VM
    row = _build(web, app, hostname="app02", px_node="pve2")
    assert row["status"] == "fehlgeschlagen"
    assert "liegt auf Node pve1 mit lokalem Storage (local-lvm)" in row["log"]
    assert not any(p.endswith("/clone") for _, p, _ in pve.calls)

    # Kopie mit demselben Namen auf pve2 -> die wird genommen
    pve.vms[9001] = dict(pve.vms[9000], node="pve2")
    row = _build(web, app, hostname="app03", px_node="pve2")
    assert row["status"] == "installiert", row["log"]
    assert "gleichnamige Kopie 9001" in row["log"]
    clone = [(p, f) for m, p, f in pve.calls if p.endswith("/clone")][-1]
    assert clone[0] == "/nodes/pve2/qemu/9001/clone" and "target" not in clone[1]
    del pve.vms[9001]

    # Template auf gemeinsamem Storage -> auf pve1 klonen, Ziel pve2
    pve.storages[0]["shared"] = 1
    row = _build(web, app, hostname="app04", px_node="pve2")
    assert row["status"] == "installiert", row["log"]
    clone = [(p, f) for m, p, f in pve.calls if p.endswith("/clone")][-1]
    assert clone[0] == "/nodes/pve1/qemu/9000/clone" and clone[1]["target"] == "pve2"
    vmid = row["plan"]["proxmox"]["vmid"]
    assert pve.vms[vmid]["node"] == "pve2" and row["plan"]["proxmox"]["node"] == "pve2"
    assert ("POST", f"/nodes/pve2/qemu/{vmid}/status/start") in [(m, p) for m, p, _ in pve.calls]


def test_backups_on_shared_storage_once(web, pve, app):
    configure_pve(web, pve)
    vms.sync_all(app.state.db, details=True)
    vm = vms.get_vm(app.state.db, proxmox.list_clusters(app.state.db)[0]["id"], 100)
    assert [b["volid"] for b in vm["backups"]] == ["pbs:backup/vm/100/2026-10-08T02:00:00Z"]   # nicht je Node


def test_action_after_migration(web, pve, app):
    configure_pve(web, pve)
    db = app.state.db
    vms.sync_all(db)
    cid = proxmox.list_clusters(db)[0]["id"]
    pve.vms[100]["node"] = "pve2"            # HA/Wartung: VM umgezogen, Inventar kennt noch pve1
    vm = vms.get_vm(db, cid, 100)
    assert vm["node"] == "pve1"
    vms.snapshot(db, vm, "nach-umzug", "")
    assert ("POST", "/nodes/pve2/qemu/100/snapshot") in [(m, p) for m, p, _ in pve.calls]
    assert vms.get_vm(db, cid, 100)["node"] == "pve2"
    vms.action(db, cid, 100, "shutdown")
    assert ("POST", "/nodes/pve2/qemu/100/status/shutdown") in [(m, p) for m, p, _ in pve.calls]


# --------------------------------------------------------------------------
# Produktion / Test / Entwicklung, VM verschieben
# --------------------------------------------------------------------------

def _wait_move(db, cluster_id, vmid):
    from syschecker_server import vmmove
    for _ in range(100):
        m = vmmove.moves(db, cluster_id, vmid, limit=1)
        if m and m[0]["status"] not in ("läuft", "Abgleich"):
            return m[0]
        time.sleep(0.1)
    raise AssertionError("Umzug nicht fertig")


@pytest.fixture
def prod(tmp_path):
    (tmp_path / "prod").mkdir()
    f = FakePve(tmp_path / "prod")
    f.vms = {9000: dict(f.vms[9000])}             # leere Produktion mit Template
    yield f
    f.close()


def test_stages(web, pve, app, api):
    configure_pve(web, pve, name="Labor")
    cid = proxmox.list_clusters(app.state.db)[0]["id"]
    r = web.post("/settings/proxmox", data={"name": "Labor", "cluster_id": str(cid), "stage": "test",
                                           "node_stages": "pve2 = Entwicklung\npve1 = prod"}, follow_redirects=False)
    assert "msg=" in r.headers["location"], r.headers["location"]
    cfg = proxmox.get_cluster(app.state.db, cid)
    assert cfg["stage"] == "test" and cfg["node_stages"] == "pve2 = dev\npve1 = prod"
    assert proxmox.stage_of(cfg, "pve1") == "prod" and proxmox.stage_of(cfg, "pve2") == "dev"
    assert proxmox.stage_of(cfg, "pve7") == "test"
    r = web.post("/settings/proxmox", data={"name": "Labor", "cluster_id": str(cid), "node_stages": "pve1 = egal"},
                 follow_redirects=False)
    assert "err=" in r.headers["location"]
    page = web.get("/settings/proxmox").text
    assert "stage-test" in page and "2 Nodes abweichend" in page
    # VM auf pve2 (Entwicklung) – Liste mit Kennzeichen und Filter
    pve.vms[100]["node"] = "pve2"
    vms.sync_all(app.state.db)
    listing = web.get("/vms").text
    assert "stage-dev" in listing and "Entwicklung</a>" not in listing          # nur eine Art -> kein Filter
    row = f'href="/vms/{proxmox.list_clusters(app.state.db)[0]["id"]}/100"'
    assert row in web.get("/vms?stage=dev").text and row not in web.get("/vms?stage=prod").text
    assert "pve2 (Entwicklung)" in web.get("/plans/new").text
    c = api.get(f"/api/v1/proxmox/clusters/{cid}").json()
    assert c["stage"] == "test" and c["stage_label"] == "Test"
    assert api.get(f"/api/v1/proxmox/choices?cluster={cid}").json()["node_stages"] == {"pve1": "prod", "pve2": "dev"}


def test_move_to_other_node(web, pve, app, api):
    configure_pve(web, pve)
    db = app.state.db
    vms.sync_all(db)
    cid = proxmox.list_clusters(db)[0]["id"]
    page = web.get(f"/vms/{cid}/100").text
    assert 'id="move"' in page and '<option value="pve2">pve2</option>' in page
    r = web.post(f"/vms/{cid}/100/migrate", data={"node": "pve1"}, follow_redirects=False)
    assert "bereits+auf+pve1" in r.headers["location"] or "bereits%20auf%20pve1" in r.headers["location"]
    r = web.post(f"/vms/{cid}/100/migrate", data={"node": "pve2"}, follow_redirects=False)
    assert "msg=" in r.headers["location"]
    m = _wait_move(db, cid, 100)
    assert m["status"] == "fertig" and m["kind"] == "node" and "pve1 → pve2 (live)" in m["message"]
    assert pve.migrations[-1][3] == {"target": "pve2", "online": "1", "with-local-disks": "1"}
    assert vms.get_vm(db, cid, 100)["node"] == "pve2"
    assert "fertig" in web.get(f"/vms/{cid}/100").text
    # API
    r = api.post(f"/api/v1/proxmox/vms/{cid}/100/migrate", json={"node": "pve1"})
    assert r.status_code == 202, r.text
    m = _wait_move(db, cid, 100)
    assert api.get(f"/api/v1/proxmox/vm-moves/{m['id']}").json()["dst_node"] == "pve1"
    assert api.post(f"/api/v1/proxmox/vms/{cid}/100/migrate", json={"node": "pve9"}).status_code == 400


def test_move_to_other_cluster(web, client, pve, prod, app, api):
    from test_vms import host_with_mac
    db = app.state.db
    configure_pve(web, pve, name="Test")
    configure_pve(web, prod, name="Produktion")
    by_name = {c["name"]: c["id"] for c in proxmox.list_clusters(db)}
    src, dst = by_name["Test"], by_name["Produktion"]
    hid = host_with_mac(app, client, "fremd01", "bc:24:11:aa:00:64")
    vms.sync_all(db)
    assert vms.get_vm(db, src, 100)["host_id"] == hid
    pol = api.post("/api/v1/vm-policies", json={"name": "nachts", "kind": "snapshot", "target": f"vms:{src}/100",
                                                "keep": 3, "time": "02:00"})
    assert pol.status_code in (200, 201), pol.text
    pve.remote_peer = prod
    page = web.get(f"/vms/{src}/100").text
    assert "In andere Umgebung" in page and "Produktion (Produktion)" in page

    data = {"cluster": str(dst), "node": "pve1", "storage": "local-lvm", "bridge": "vmbr0"}
    r = web.post(f"/vms/{src}/100/move", data=dict(data, confirm_name="falsch"), follow_redirects=False)
    assert "err=" in r.headers["location"]
    r = web.post(f"/vms/{src}/100/move", data=dict(data, confirm_name="fremd01", node="pve9"), follow_redirects=False)
    assert "err=" in r.headers["location"] and "pve9" in r.headers["location"]
    r = web.post(f"/vms/{src}/100/move", data=dict(data, confirm_name="fremd01"), follow_redirects=False)
    assert "msg=" in r.headers["location"], r.headers["location"]
    m = _wait_move(db, src, 100)
    assert m["status"] == "fertig", m["message"]
    call = pve.remote_calls[-1]
    assert call["target-storage"] == "local-lvm" and call["target-bridge"] == "vmbr0" and call["online"] == "1"
    assert call["delete"] == "0" and call["target-vmid"] == "100"
    assert f"fingerprint={prod.fingerprint}" in call["target-endpoint"]
    # Ziel hat die VM, Quelle steht ausgeschaltet; Host gehört jetzt zur VM in Produktion
    assert prod.vms[100]["status"] == "running" and pve.vms[100]["status"] == "stopped"
    assert vms.get_vm(db, dst, 100)["host_id"] == hid and vms.get_vm(db, src, 100)["host_id"] is None
    assert vms.vm_for_host(db, hid)["cluster_id"] == dst
    assert "umgezogen nach Produktion" in web.get("/vms").text                # alte Kopie gekennzeichnet
    assert db.one("SELECT target FROM vm_policies")["target"] == f"vms:{dst}/100"
    assert any(mv["kind"] == "cluster" for mv in api.get("/api/v1/proxmox/vm-moves").json())

    # Rückweg mit Löschen der Quelle über die API; VMID 100 ist im Test-Cluster noch belegt -> neue ID
    prod.remote_peer = pve
    r = api.post(f"/api/v1/proxmox/vms/{dst}/100/move", json={"cluster": src, "storage": "local-lvm",
                                                               "bridge": "vmbr0", "delete_source": True,
                                                               "confirm_name": "fremd01"})
    assert r.status_code == 202, r.text
    m = _wait_move(db, dst, 100)
    assert m["status"] == "fertig", m["message"]
    assert m["dst_vmid"] != 100 and 100 not in prod.vms and m["dst_vmid"] in pve.vms

    # Ziel ohne Zertifikatsprüfung -> abgelehnt (Token würde ungeprüft weitergegeben)
    cfg = proxmox.get_cluster(db, dst)
    proxmox.save_cluster(db, dict(cfg, tls_mode="none"), dst)
    r = api.post(f"/api/v1/proxmox/vms/{src}/{m['dst_vmid']}/move",
                 json={"cluster": dst, "storage": "x", "bridge": "y", "confirm_name": "fremd01"})
    assert r.status_code == 400 and "Zertifikat" in r.json()["detail"]
