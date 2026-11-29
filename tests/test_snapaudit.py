"""Snapshots aufräumen: verwaiste (Plan weg/geändert), liegen gebliebene automatische, hängende vzdump, alte."""

import json
import time

from syschecker_server import snapaudit, vmpolicy, vms
from test_vmpolicy import pve  # noqa: F401 – Fixture


def test_flags_on_vm_page_and_overview(app, web, pve):  # noqa: F811
    db = app.state.db
    vms.sync_all(db, details=True)
    vm = db.one("SELECT cluster_id, vmid FROM proxmox_vms WHERE vmid = 100")
    web.post("/vm-policies", data={"name": "Stündlich", "kind": "snapshot", "target": "all", "keep": "3",
                                   "time": "01:00", "days": list("1234567"), "enabled": "1"})
    pid = db.one("SELECT id FROM vm_policies WHERE name = 'Stündlich'")["id"]
    now = int(time.time())
    day = 86400
    snaps = [{"name": f"auto{pid}_20261128", "time": now - 2 * day},          # Plan aktiv, wählt die VM: ok
             {"name": "auto999_20260101", "time": now - 300 * day},          # Plan gibt es nicht mehr
             {"name": "sc-auto-20261001-010000", "time": now - 60 * day},    # Update-Snapshot liegen geblieben
             {"name": "sc-auto-20261127-010000", "time": now - 2 * day},     # noch in der Aufbewahrung: ok
             {"name": "vzdump", "time": now - 3 * day},                      # abgebrochene Sicherung
             {"name": "vor-umbau", "time": now - 45 * day},                  # von Hand, alt
             {"name": "gestern", "time": now - day}]                         # von Hand, frisch: ok
    db.execute("UPDATE proxmox_vms SET snapshots_json = ? WHERE vmid = 100", (json.dumps(snaps),))
    flags = {f["name"]: f["kind"] for f in snapaudit.check(db, db.one("SELECT * FROM proxmox_vms WHERE vmid = 100"))}
    assert flags == {"auto999_20260101": "orphan", "sc-auto-20261001-010000": "stale", "vzdump": "stuck",
                     "vor-umbau": "old"}
    # Plan wählt die VM nicht mehr aus bzw. macht keine Snapshots mehr: dessen Snapshots sind verwaist
    db.execute("UPDATE vm_policies SET target = 'vms:9/9' WHERE id = ?", (pid,))
    flags = {f["name"]: f["reason"] for f in snapaudit.check(db, db.one("SELECT * FROM proxmox_vms WHERE vmid = 100"))}
    assert "wählt diese VM nicht mehr aus" in flags[f"auto{pid}_20261128"]
    db.execute("UPDATE vm_policies SET target = 'all' WHERE id = ?", (pid,))
    # VM-Seite: Hinweis und Plakette je Snapshot
    page = web.get(f"/vms/{vm['cluster_id']}/100").text
    assert "4 Snapshot(s) aufräumen?" in page and "verwaist" in page and "Plan gibt es nicht mehr" in page
    assert "Sicherung hängen geblieben" in page and "45 Tage alt" in page
    # Proxmox-Übersicht: Liste mit Link zur VM
    page = web.get("/proxmox-health").text
    assert 'id="snapshots-aufraeumen"' in page and f'href="/vms/{vm["cluster_id"]}/100#snapshots"' in page
    assert "auto999_20260101" in page and "gestern" not in page.split('id="snapshots-aufraeumen"')[1].split("</section>")[0]
    # nichts Auffälliges: kein Abschnitt
    db.execute("UPDATE proxmox_vms SET snapshots_json = '[]'")
    assert 'id="snapshots-aufraeumen"' not in web.get("/proxmox-health").text
    assert vmpolicy  # Import genutzt


def test_snapshot_cleanup_api(app, web, api, pve):  # noqa: F811
    db = app.state.db
    vms.sync_all(db, details=True)
    db.execute("UPDATE proxmox_vms SET snapshots_json = ? WHERE vmid = 100",
               (json.dumps([{"name": "auto77_x", "time": int(time.time()) - 86400}]),))
    r = api.get("/api/v1/proxmox/snapshots/cleanup").json()
    assert [(v["vmid"], [s["kind"] for s in v["snaps"]]) for v in r] == [(100, ["orphan"])]
