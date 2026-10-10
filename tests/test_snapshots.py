"""Snapshots an der VM: erstellen, löschen, zurücksetzen (gegen nachgebaute Proxmox-API)."""

from syschecker_server import vms
from test_users import login, make_user
from test_vms import pve  # noqa: F401  (Fixture)


def test_snapshot_create_delete_rollback(app, web, pve):
    db = app.state.db
    vms.sync_all(db, details=True)
    cid = vms.proxmox.list_clusters(db)[0]["id"]
    url = f"/vms/{cid}/100/snapshot"
    r = web.post(url, data={"action": "create", "name": "vor-umbau", "description": "Test"}, follow_redirects=False)
    assert "msg=" in r.headers["location"], r.headers["location"]
    assert "vor-umbau" in [s["name"] for s in vms.get_vm(db, cid, 100)["snapshots"]]
    assert "vor-umbau" in web.get(f"/vms/{cid}/100").text
    r = web.post(url, data={"action": "create", "name": "1; rm"}, follow_redirects=False)
    assert "err=" in r.headers["location"]
    # Zurücksetzen nur mit Namen
    r = web.post(url, data={"action": "rollback", "name": "vor-update", "confirm_name": "falsch"},
                 follow_redirects=False)
    assert "err=" in r.headers["location"] and pve.rolled_back == []
    web.post(url, data={"action": "rollback", "name": "vor-update", "confirm_name": "fremd01", "start": "1"})
    assert pve.rolled_back == [(100, "vor-update", "1")]
    # Operator darf erstellen, aber nicht zurücksetzen/löschen
    make_user(web, "otto", "operator")
    o = login(app, "otto", "langes-passwort-1")
    assert o.post(url, data={"action": "create", "name": "otto-test"}, follow_redirects=False).status_code == 303
    assert o.post(url, data={"action": "delete", "name": "otto-test"}).status_code == 403
    assert o.post(url, data={"action": "rollback", "name": "vor-update", "confirm_name": "fremd01"}).status_code == 403
    web.post(url, data={"action": "delete", "name": "otto-test"})
    assert "otto-test" not in [s["name"] for s in vms.get_vm(db, cid, 100)["snapshots"]]
