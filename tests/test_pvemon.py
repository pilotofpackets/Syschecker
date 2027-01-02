"""Proxmox selbst überwachen: Nodes, Storages, ZFS, Ceph, Quorum, Zertifikate (gegen FakePve)."""

import shutil
import time

import pytest

from fake_pve import FakePve
from syschecker_server import proxmox, pvemon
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


class Recorder:
    def __init__(self):
        self.sent = []

    def emit(self, kind, title, body="", host=None, **kw):
        self.sent.append((kind, title))


@pytest.fixture
def rec(monkeypatch):
    r = Recorder()
    monkeypatch.setattr(pvemon, "notifier", r)
    return r


def cluster(app):
    return proxmox.list_clusters(app.state.db)[0]


def keys(result):
    return {i["key"]: i["severity"] for i in result["issues"]}


def test_collect_reads_everything(app, pve):
    data = pvemon.collect(proxmox.ProxmoxClient(cluster(app), timeout=10))
    node = data["nodes"][0]
    assert node["online"] and node["load"] == 0.5 and node["updates"] == 1
    assert node["pve_version"].startswith("pve-manager/8.2.4") and node["kernel"] == "Linux 6.8.12-1-pve #1"
    assert node["certs"][0]["filename"] == "pve-ssl.pem"
    assert {s["storage"] for s in data["storages"]} == {"local-lvm", "pbs"}
    assert data["zfs"][0]["health"] == "ONLINE"
    assert data["ceph"] is None                          # kein Ceph eingerichtet -> kein Fehler
    assert data["quorum"] == {"name": "lab", "quorate": True, "nodes": 1}
    # nur lesende Aufrufe
    assert {m for m, _, _ in pve.calls} == {"GET"}


def test_shared_storage_counted_once(app, pve):
    pve.storages.append(dict(pve.storages[1], node="pve2"))
    data = pvemon.collect(proxmox.ProxmoxClient(cluster(app), timeout=10))
    assert [s["storage"] for s in data["storages"]].count("pbs") == 1


def test_dir_storages_on_same_disk(app, web, pve):
    """cloud-backup unter /var/lib/vz liegt auf derselben Platte wie local: Proxmox meldet für beide die Belegung des
    ganzen Dateisystems. syschecker kennzeichnet das, warnt nur einmal und zeigt den echten Inhalt (Sicherungen)."""
    fs = {"plugintype": "dir", "shared": 0, "status": "available", "node": "pve1", "disk": 95 << 30, "maxdisk": 100 << 30}
    pve.storages += [dict(fs, storage="local", content="iso,vztmpl,backup"),
                     dict(fs, storage="cloud-backup", content="backup"),
                     dict(fs, storage="andere-platte", content="images", disk=10 << 30)]   # gleich groß, aber andere Belegung
    pve.storage_backups["cloud-backup"] = [{"volid": "cloud-backup:backup/vzdump-qemu-101.vma.zst", "size": 3 << 30}]
    data = pvemon.collect(proxmox.ProxmoxClient(cluster(app), timeout=10))
    by = {s["storage"]: s for s in data["storages"]}
    assert by["cloud-backup"]["same_fs"] == "local" and "same_fs" not in by["local"]
    assert "same_fs" not in by["andere-platte"] and "same_fs" not in by["local-lvm"]
    assert by["cloud-backup"]["backup_count"] == 1 and by["cloud-backup"]["backup_bytes"] == 3 << 30
    assert "backup_count" not in by["local"]                     # Abfrage scheitert: einfach keine Angabe
    assert "backup_count" not in by["andere-platte"]             # ohne Inhaltstyp „backup“ keine Abfrage
    assert {m for m, _, _ in pve.calls} == {"GET"}
    issues = {i["key"] for i in pvemon.evaluate(data, dict(pvemon.DEFAULTS))}
    assert "storage:pve1/local:full" in issues and not any("cloud-backup" in k for k in issues)

    pvemon.check_cluster(app.state.db, cluster(app))
    s = {x["storage"]: x for x in pvemon.overview(app.state.db)[0]["data"]["storages"]}
    assert s["cloud-backup"]["same_fs"] == "local"
    page = web.get("/proxmox-health").text
    assert "gleiche Platte wie local" in page and "Inhalt: 1 Sicherung" in page


def test_evaluate_thresholds():
    cfg = dict(pvemon.DEFAULTS)
    now = 1_800_000_000
    data = {"nodes": [{"node": "a", "online": False},
                      {"node": "b", "online": True, "mem": 97, "maxmem": 100, "maxcpu": 2, "load": 5.0, "updates": 3,
                       "certs": [{"filename": "pve-ssl.pem", "notafter": now + 3 * 86400},
                                 {"filename": "alt.pem", "notafter": now + 20 * 86400},
                                 {"filename": "gut.pem", "notafter": now + 200 * 86400}]}],
            "storages": [{"storage": "s1", "node": "b", "shared": False, "active": True, "used": 90, "total": 100},
                         {"storage": "s2", "node": "b", "shared": True, "active": True, "used": 96, "total": 100},
                         {"storage": "s3", "node": "b", "shared": False, "active": False, "used": 0, "total": 0},
                         {"storage": "s4", "node": "b", "shared": False, "active": True, "used": 10, "total": 100}],
            "zfs": [{"node": "b", "name": "rpool", "health": "DEGRADED"}],
            "ceph": {"status": "HEALTH_WARN", "checks": ["OSD_DOWN: 1 osds down"]},
            "quorum": {"name": "lab", "quorate": False, "nodes": 2}}
    issues = pvemon.evaluate(data, cfg, {"b/s4": {"days": 5.0}}, at=now)
    got = {i["key"]: i["severity"] for i in issues}
    assert got == {
        "node:a:offline": "critical", "node:b:mem": "warning", "node:b:load": "warning", "node:b:updates": "info",
        "node:b:cert:pve-ssl.pem": "critical", "node:b:cert:alt.pem": "warning",
        "storage:b/s1:full": "warning", "storage:s2:full": "critical", "storage:b/s3:down": "critical",
        "storage:b/s4:forecast": "warning", "zfs:b/rpool": "critical", "ceph": "warning", "quorum": "critical"}
    assert issues[0]["severity"] == "critical" and issues[-1]["severity"] == "info"
    assert any("OSD_DOWN" in i["message"] for i in issues)
    cfg["forecast_days"] = 0                             # Prognose-Warnung abgeschaltet
    assert "storage:b/s4:forecast" not in {i["key"] for i in pvemon.evaluate(data, cfg, {"b/s4": {"days": 5.0}}, at=now)}


def test_notifies_on_change_and_resolve(app, pve, rec):
    db = app.state.db
    c = cluster(app)
    first = pvemon.check_cluster(db, c, at=1_800_000_000 - 86400 * 400)
    assert keys(first) == {"node:pve1:updates": "info"}
    pve.storages[0]["disk"] = 96 << 30                   # local-lvm voll
    pve.zfs[0]["health"] = "DEGRADED"
    pve.ceph = {"health": {"status": "HEALTH_ERR", "checks": {"MON_DOWN": {"summary": {"message": "1/3 mons down"}}}}}
    r = pvemon.check_cluster(db, c, at=1_800_000_000 - 86400 * 400 + 300)
    assert keys(r)["storage:pve1/local-lvm:full"] == "critical" and keys(r)["zfs:pve1/rpool"] == "critical"
    assert keys(r)["ceph"] == "critical"
    assert sorted(k for k, _ in rec.sent) == ["proxmox_problem"] * 3
    assert any("1/3 mons down" in t for _, t in rec.sent)
    rec.sent.clear()
    pvemon.check_cluster(db, c, at=1_800_000_000 - 86400 * 400 + 600)   # unverändert: keine Meldung
    assert rec.sent == []
    pve.zfs[0]["health"] = "ONLINE"
    pvemon.check_cluster(db, c, at=1_800_000_000 - 86400 * 400 + 900)
    assert rec.sent == [("proxmox_ok", "Proxmox Standort A: behoben – ZFS-Pool rpool auf pve1: DEGRADED")]
    assert pvemon.problem_count(db) == 2


def test_first_run_does_not_flood(app, pve, rec):
    pve.quorate = 0
    r = pvemon.check_cluster(app.state.db, cluster(app))
    assert keys(r)["quorum"] == "critical" and rec.sent == []


def test_api_unreachable_is_a_problem(app, pve, rec):
    db = app.state.db
    c = cluster(app)
    pvemon.check_cluster(db, c)
    pve.close()
    r = pvemon.check_cluster(db, dict(c, url="https://127.0.0.1:1"))
    assert r["error"] and keys(r) == {"api": "critical"}
    assert rec.sent[0][0] == "proxmox_problem" and "nicht erreichbar" in rec.sent[0][1]


def test_storage_forecast_from_samples(app, pve):
    db = app.state.db
    c = cluster(app)
    start = int(time.time()) - 6 * 86400
    for step in range(0, 6 * 24, 2):                      # alle 2 h 0,5 GiB mehr belegt (6 GiB/Tag)
        pve.storages[0]["disk"] = (40 << 30) + step * (1 << 30) // 4
        pvemon.check_cluster(db, c, at=start + step * 3600)
    fc = pvemon.storage_forecasts(db, c["id"])
    days = fc["pve1/local-lvm"]["days"]
    assert days is not None and 0 < days < 10
    r = pvemon.check_cluster(db, c)
    assert keys(r)["storage:pve1/local-lvm:forecast"] == "warning"
    ov = pvemon.overview(db)[0]
    s = next(s for s in ov["data"]["storages"] if s["storage"] == "local-lvm")
    assert s["pct"] > 70 and s["forecast_days"] is not None


def test_page_dashboard_and_settings(app, web, pve):
    page = web.get("/proxmox-health").text
    assert "noch nicht geprüft" in page and "Sys.Audit" in page
    assert "Proxmox-Probleme" not in web.get("/").text   # Kachel erst nach der ersten Prüfung
    pve.zfs[0]["health"] = "FAULTED"
    r = web.post("/proxmox-health/check")
    assert "Geprüft – 1 Problem" in r.text and "ZFS-Pool rpool auf pve1: FAULTED" in r.text
    assert "pve-manager/8.2.4" in r.text and "local-lvm" in r.text
    assert "Proxmox-Probleme</span>" in web.get("/").text
    r = web.post("/proxmox-health/settings", data={"enabled": "1", "storage_warn": "90", "storage_crit": "80"})
    assert "kritisch muss über Warnung liegen" in r.text
    r = web.post("/proxmox-health/settings", data={"enabled": "1", "storage_warn": "70", "storage_crit": "90",
                                                   "forecast_days": "7", "cert_days": "21", "mem_warn": "90",
                                                   "load_factor": "1,5"})
    assert "Grenzwerte gespeichert" in r.text
    assert pvemon.config(app.state.db)["load_factor"] == 1.5 and pvemon.config(app.state.db)["storage_warn"] == 70


def test_viewer_cannot_check_or_configure(app, web, pve, client):
    make_user(web, "leser", "viewer")
    client.post("/login", data={"username": "leser", "password": "langes-passwort-1"})
    assert client.get("/proxmox-health").status_code == 200
    assert client.post("/proxmox-health/check").status_code == 403
    assert client.post("/proxmox-health/settings", data={"storage_warn": "60"}).status_code == 403


def test_api(app, api, pve):
    assert api.get("/api/v1/proxmox/health").json()[0]["checked_at"] is None
    r = api.post("/api/v1/proxmox/health/check").json()
    assert r["Standort A"]["error"] == "" and r["Standort A"]["issues"][0]["key"] == "node:pve1:updates"
    ov = api.get("/api/v1/proxmox/health").json()[0]
    assert ov["data"]["nodes"][0]["node"] == "pve1" and ov["issues"]
    assert api.get("/api/v1/proxmox/health/settings").json()["storage_warn"] == 85
    assert api.put("/api/v1/proxmox/health/settings", json={"storage_warn": 120}).status_code == 400
    s = api.put("/api/v1/proxmox/health/settings", json={"enabled": False, "cert_days": 14}).json()
    assert s["enabled"] is False and s["cert_days"] == 14
    assert "proxmox_problems" in api.get("/api/v1/summary").json()


def test_scheduled_task_respects_enabled(app, pve, monkeypatch):
    db = app.state.db
    ran = []
    monkeypatch.setattr(pvemon, "check_all", lambda d: ran.append(1))
    monkeypatch.setattr(pvemon, "_last", {"run": 0.0})
    pvemon.save_config(db, {"enabled": False})
    tick = pvemon.scheduled_task(db)
    tick(time.time())
    assert pvemon._last["run"] == 0.0
    pvemon.save_config(db, {"enabled": True})
    tick(time.time())
    assert pvemon._last["run"] > 0


def test_node_disks_smart_and_wearout(app, web, pve):
    """Festplatten der Nodes: SMART-Fehler kritisch, SSD-Abnutzung ab 80 % Warnung / 95 % kritisch."""
    db = app.state.db
    c = proxmox.get_cluster(db)
    r = pvemon.check_cluster(db, c)
    disks = {d["dev"]: d for d in r["data"]["disks"]}
    assert disks["/dev/nvme0n1"]["used"] == 3 and disks["/dev/sda"]["used"] is None        # wearout = Restlebensdauer
    assert not [i for i in r["issues"] if i["key"].startswith("disk:")]
    pve.disks[0]["wearout"] = 15                                                       # 85 % abgenutzt
    pve.disks[1]["health"] = "FAILED"
    issues = {i["key"]: i for i in pvemon.check_cluster(db, c)["issues"] if i["key"].startswith("disk:")}
    assert issues["disk:pve1/S5GXNX0R:wear"]["severity"] == "warning" and "85 %" in issues["disk:pve1/S5GXNX0R:wear"]["message"]
    assert issues["disk:pve1/WD-WCC7K"]["severity"] == "critical"
    pvemon.save_config(db, {"wear_warn": "90", "wear_crit": "99"})
    assert "disk:pve1/S5GXNX0R:wear" not in {i["key"] for i in pvemon.check_cluster(db, c)["issues"]}
    page = web.get("/proxmox-health").text
    assert "Festplatten" in page and "SMART-Fehler" in page and "85 % abgenutzt" in page and 'name="wear_warn"' in page


def test_node_updates_listed_read_only(app, web, api, pve):
    """Updates der Nodes: Paketliste mit Kernel-/QEMU-Hinweis – nur Anzeige, syschecker stößt nichts an."""
    pve.apt_updates = [
        {"Package": "pve-manager", "OldVersion": "8.2.4", "Version": "8.2.7", "Origin": "Proxmox"},
        {"Package": "proxmox-kernel-6.8", "OldVersion": "6.8.12-1", "Version": "6.8.12-4", "Origin": "Proxmox"},
        {"Package": "pve-qemu-kvm", "OldVersion": "9.0.2-2", "Version": "9.0.2-4", "Origin": "Proxmox"},
        {"Package": "openssl", "OldVersion": "3.0.14-1~deb12u1", "Version": "3.0.15-1~deb12u1", "Origin": "Debian"}]
    node = pvemon.collect(proxmox.ProxmoxClient(cluster(app), timeout=10))["nodes"][0]
    assert node["updates"] == 4 and node["update_kernel"] and node["update_qemu"]
    assert [(u["package"], u["kind"]) for u in node["update_list"]] == [
        ("proxmox-kernel-6.8", "kernel"), ("pve-qemu-kvm", "qemu"), ("pve-manager", "pve"), ("openssl", "other")]
    assert node["update_list"][3] == {"package": "openssl", "old": "3.0.14-1~deb12u1", "new": "3.0.15-1~deb12u1",
                                      "origin": "Debian", "kind": "other"}
    pvemon.check_all(app.state.db)
    issue = next(i for i in api.get("/api/v1/proxmox/health").json()[0]["issues"] if i["key"] == "node:pve1:updates")
    assert issue["severity"] == "info" and "Neustart des Nodes" in issue["message"]
    page = web.get("/proxmox-health").text
    assert "proxmox-kernel-6.8" in page and "nie Updates" in page and "neuer Kernel" in page
    assert {m for m, _, _ in pve.calls} == {"GET"}                       # nichts installiert, nichts angestoßen


def test_overbooked_memory_is_reported(app, pve):
    """Laufende VMs dürfen zusammen mehr RAM nutzen, als der Node hat: Warnung, mit vollem Swap kritisch."""
    from syschecker_server import proxmox
    client = proxmox.ProxmoxClient(proxmox.list_clusters(app.state.db)[0])
    found = lambda: {i["key"]: i for i in pvemon.evaluate(pvemon.collect(client), dict(pvemon.DEFAULTS))
                     if i["key"].endswith("overbooked")}
    pve.vms[100].update(status="running", maxmem=30 << 30)
    assert not found()
    pve.vms[100]["maxmem"] = 54 << 30
    i = found()["node:pve1:overbooked"]
    assert i["severity"] == "warning" and "54 GB nutzen, vorhanden sind 32 GB" in i["message"]
    pve.swap = {"used": 8 << 30, "total": 8 << 30}
    i = found()["node:pve1:overbooked"]
    assert i["severity"] == "critical" and "Swap ist voll" in i["message"]
    pve.vms[100]["status"] = "stopped"                                   # ausgeschaltete zählen nicht
    assert not found()
