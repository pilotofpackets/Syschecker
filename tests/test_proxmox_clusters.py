"""Mehrere Proxmox-Umgebungen."""

import json
import shutil
import time

import pytest

from fake_pve import FakePve
from syschecker_server import proxmox
from test_plans import configure_pve, plan_form


@pytest.fixture
def two_pve(tmp_path):
    if not shutil.which("openssl"):
        pytest.skip("openssl fehlt")
    (tmp_path / "a").mkdir()
    (tmp_path / "b").mkdir()
    a, b = FakePve(tmp_path / "a"), FakePve(tmp_path / "b")
    yield a, b
    a.close()
    b.close()


def test_migration_of_single_config(app):
    db = app.state.db
    db.set_setting("proxmox_config", json.dumps({"url": "https://pve.lan:8006", "token_id": "root@pam!x",
                                                 "token_secret": "s", "node": "pve1"}))
    clusters = proxmox.list_clusters(db)
    assert [c["name"] for c in clusters] == ["Standard"] and clusters[0]["node"] == "pve1"
    assert db.get_setting("proxmox_config") is None
    assert proxmox.load_config(db)["url"] == "https://pve.lan:8006"


def test_two_environments_and_plan_selection(app, web, two_pve):
    db = app.state.db
    a, b = two_pve
    configure_pve(web, a, "Standort A")
    configure_pve(web, b, "Standort B")
    clusters = {c["name"]: c for c in proxmox.list_clusters(db)}
    assert set(clusters) == {"Standort A", "Standort B"}
    page = web.get("/settings/proxmox").text                         # Übersicht: eine Karte je Umgebung
    assert "Standort A" in page and "Standort B" in page and 'href="/settings/proxmox?cluster=new"' in page
    assert f'href="/settings/proxmox?cluster={clusters["Standort B"]["id"]}"' in page
    assert 'name="token_secret"' not in page                          # Formular erst auf der Seite der Umgebung
    env = web.get(f"/settings/proxmox?cluster={clusters['Standort B']['id']}").text
    assert 'name="token_secret"' in env and "Umgebung entfernen" in env and 'value="Standort B"' in env
    assert "Snapshot vor Updates" in web.get("/settings/proxmox/safety").text
    r = web.post("/settings/proxmox/safety", data={"keep": "3", "max_days": "14", "on_error": "block"},
                 follow_redirects=False)
    assert r.headers["location"].startswith("/settings/proxmox/safety?")
    # doppelter Name wird abgelehnt
    r = web.post("/settings/proxmox", data={"name": "Standort A", "url": a.url}, follow_redirects=False)
    assert "err=" in r.headers["location"]
    # Auswahllisten je Umgebung (für das Formular)
    d = web.get(f"/proxmox/choices?cluster={clusters['Standort B']['id']}").json()
    assert d["nodes"] == ["pve1"] and d["templates"][0]["vmid"] == 9000
    assert "Standort B" in web.get("/plans/new").text
    # Bauplan für Standort B -> VM wird dort gebaut, nicht in A
    r = web.post("/plans", data=plan_form(method="proxmox", hostname="b01", px_cluster=str(clusters["Standort B"]["id"]),
                                          px_node="pve1", px_template="9000"), follow_redirects=False)
    pid = int(r.headers["location"].split("/")[2].split("?")[0])
    for _ in range(100):
        if db.get_plan(pid)["status"] in ("installiert", "fehlgeschlagen"):
            break
        time.sleep(0.1)
    row = db.get_plan(pid)
    assert row["status"] == "installiert", row["log"]
    assert row["plan"]["proxmox"]["cluster"] == clusters["Standort B"]["id"]
    assert any(p.endswith("/clone") for _, p, _ in b.calls) and not any(p.endswith("/clone") for _, p, _ in a.calls)
    # Umgebung entfernen
    web.post(f"/settings/proxmox/{clusters['Standort A']['id']}/delete")
    assert [c["name"] for c in proxmox.list_clusters(db)] == ["Standort B"]


def test_build_fails_cleanly_without_environment(app, web):
    db = app.state.db
    pid = db.save_plan({"hostname": "x", "method": "proxmox", "profile": "", "mac": "", "network": {}, "users": [],
                        "packages": [], "proxmox": {"cluster": 99, "template": 9000, "node": "pve1"}}, "t")
    proxmox.build_vm(db, pid)
    row = db.get_plan(pid)
    assert row["status"] == "fehlgeschlagen" and "nicht gefunden" in row["log"]
