"""Proxmox-Nodes: harter Schutz (nie Updates, Neustarts, Änderungen) und Einrichtung von Sicherungszielen per Agent."""

import json
import os
import sys

import pytest

from conftest import enroll, make_report
from test_vmpolicy import add_target, pve  # noqa: F401 – Fixture: Proxmox-Umgebung (sonst zeigt die Seite die Einrichtung)

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "agent"))
import syschecker_agent as agent  # noqa: E402

PVE_PKGS = [{"name": "pve-manager", "version": "8.2.4", "arch": "amd64"},
            {"name": "openssl", "version": "3.0.13", "arch": "amd64"}]


def pve_node(client, name="pve1", version="0.11.37"):
    creds = enroll(client, name)
    from fastapi.testclient import TestClient
    a = TestClient(client.app)
    a.headers["Authorization"] = f"Bearer {creds['agent_token']}"
    rep = make_report(name, packages=PVE_PKGS)
    rep["agent_version"] = version
    assert a.post("/api/v1/agent/report", json=rep).status_code == 200
    return creds["host_id"], a


def test_detected_and_everything_but_reading_refused(app, client, web):
    db = app.state.db
    hid, a = pve_node(client)
    assert db.get_host(hid)["pve_node"] == 1
    # ein Auftrag, der schon vor der Erkennung anstand, wird nie ausgeliefert
    db.execute("INSERT INTO jobs(host_id, type, params_json, created_at, created_by, immediate, status) "
               "VALUES(?, 'upgrade', '{}', 1, 'alt', 0, 'pending')", (hid,))
    up = db.create_job(hid, "upgrade", {}, created_by="Zeitplan")
    rb = db.create_job(hid, "reboot", {}, created_by="admin", explicit=True)      # auch ausdrücklich: nein
    au = db.create_job(hid, "agent_update", {}, created_by="Zeitplan")            # Agent-Update auch automatisch
    ref = db.create_job(hid, "refresh", {}, created_by="admin")
    for jid in (up, rb):
        j = db.get_job(jid)
        assert j["status"] == "failed" and "Proxmox-Node – geschützt" in j["output"]
    delivered = a.get("/api/v1/agent/jobs").json()["jobs"]
    assert [j["type"] for j in delivered] == ["agent_update"] and delivered[0]["id"] == au   # danach erst der Rest
    assert db.get_job(ref)["status"] == "pending"
    old = db.query("SELECT status, output FROM jobs WHERE host_id = ? AND created_by = 'alt'", (hid,))[0]
    assert old["status"] == "failed" and "geschützt" in old["output"]
    # Sicherungsziel einrichten nur ausdrücklich vom Admin
    assert db.get_job(db.create_job(hid, "pve_backup_setup", {}, created_by="Zeitplan"))["status"] == "failed"


def test_bulk_schedules_and_host_page(app, client, web):
    db = app.state.db
    hid, _ = pve_node(client, version="0.11.24")
    enroll(client, "web01")
    r = web.post("/bulk", data={"type": "upgrade", "target": "all", "back": "/jobs"}, follow_redirects=True)
    assert "1 gesperrter Host ausgelassen" in r.text
    assert not db.query("SELECT 1 FROM jobs WHERE host_id = ? AND type = 'upgrade'", (hid,))
    from syschecker_server.scheduling import update_lock_reason
    host = db.get_host(hid)
    assert update_lock_reason(host, "upgrade") and update_lock_reason(host, "pve_backup_setup")
    assert not update_lock_reason(host, "refresh") and not update_lock_reason(host, "agent_update")
    assert not update_lock_reason(host, "pve_backup_setup", explicit=True)
    page = web.get(f"/hosts/{hid}").text
    assert "Proxmox-Node – geschützt" in page
    # Agent-Knopf nur, wenn er sich selbst aktualisieren kann und eine neuere Version da ist
    from syschecker_server import signing
    rel = signing.agent_release(app.state.settings)
    assert "neu installieren" in page and "Nur den Agent aktualisieren" not in page      # ohne Update-Schlüssel
    import json as _json
    facts = _json.loads(db.one("SELECT facts_json FROM hosts WHERE id = ?", (hid,))["facts_json"])
    facts["agent_update_key"] = signing.key_fingerprint(rel.get("pubkey", ""))
    db.execute("UPDATE hosts SET facts_json = ? WHERE id = ?", (_json.dumps(facts), hid))
    if rel.get("sig"):
        page = web.get(f"/hosts/{hid}").text
        assert f"Nur den Agent aktualisieren (0.11.24 → {rel['version']})" in page
    db.execute("UPDATE hosts SET agent_version = ? WHERE id = ?", (rel["version"], hid))
    page = web.get(f"/hosts/{hid}").text
    assert f"Agent aktuell ({rel['version']})" in page and "Nur den Agent aktualisieren" not in page
    assert "Updates installieren</button>" not in page
    # Updates über die Host-Seite: abgelehnt, kein Job
    r = web.post(f"/hosts/{hid}/jobs", data={"type": "upgrade"}, follow_redirects=True)
    assert "geschützt" in r.text
    assert not db.query("SELECT 1 FROM jobs WHERE host_id = ? AND type = 'upgrade'", (hid,))


def test_node_setup_without_secrets_in_job(app, client, web, api, pve):
    db = app.state.db
    hid, a = pve_node(client)
    tid = add_target(web, name="Box", type="restic", via_storage="stage-sb", keep="14",
                     restic_repo="sftp://u1@u1.your-storagebox.de:23//home/restic", restic_sftp_pass="BoxPW-geheim",
                     restic_known_host="ssh-ed25519 AAAAC3box\nssh-rsa AAAAB3box", encrypt="on",
                     encrypt_pass="r" * 16, encrypt_pass2="r" * 16)
    page = web.get(f"/vm-backup-targets/{tid}/setup").text
    assert "Automatisch über den syschecker-Agent" in page and "pve1" in page and "noch nicht eingerichtet" in page
    r = web.post(f"/vm-backup-targets/{tid}/nodes", follow_redirects=True)
    assert "Einrichtung auf 1 Node gestartet" in r.text
    job = db.query("SELECT * FROM jobs WHERE host_id = ? AND type = 'pve_backup_setup'", (hid,))[0]
    assert "BoxPW-geheim" not in job["params_json"] and "r" * 16 not in job["params_json"]
    assert "BoxPW-geheim" not in json.dumps(api.get("/api/v1/jobs?limit=50").json())
    # erst bei der Übergabe an den Agent kommen die Zugangsdaten dazu
    got = a.get("/api/v1/agent/jobs").json()["jobs"]
    p = got[0]["params"]
    assert got[0]["type"] == "pve_backup_setup" and p["mode"] == "restic" and p["packages"] == ["restic", "rclone"]
    assert p["rclone"]["options"]["pass"] == "BoxPW-geheim" and p["files"]["pass"] == "r" * 16
    assert p["repo"].startswith("rclone:") and "RCLONE_CONFIG=" in p["files"]["env"]
    assert "läuft" in web.get(f"/vm-backup-targets/{tid}/setup").text
    a.post(f"/api/v1/agent/jobs/{got[0]['id']}", json={"status": "success", "exit_code": 0,
                                                       "output": "Verbindung ok\nsyschecker-setup: OK"})
    st = api.get(f"/api/v1/vm-backup-targets/{tid}/setup").json()["nodes"]
    assert st[0]["state"] == "ok"
    assert "1/1 eingerichtet" in web.get("/vm-policies").text
    # Ziel geändert -> veraltet
    web.post("/vm-backup-targets", data={"id": tid, "name": "Box", "type": "restic", "via_storage": "stage-sb",
                                         "keep": "7", "restic_repo": "sftp://u1@u1.your-storagebox.de:23//home/restic",
                                         "restic_known_host": "ssh-ed25519 AAAAC3box\nssh-rsa AAAAB3box",
                                         "encrypt": "on"})
    assert api.get(f"/api/v1/vm-backup-targets/{tid}/setup").json()["nodes"][0]["state"] == "outdated"
    # Ziel löschen -> auf dem Node entfernen
    web.post(f"/vm-backup-targets/{tid}/delete")
    got = a.get("/api/v1/agent/jobs").json()["jobs"]
    assert got and got[-1]["params"]["action"] == "remove" and got[-1]["params"]["storage"] == "stage-sb"


def test_no_node_means_manual_command(app, web):
    tid = add_target(web, name="Wasabi", type="s3", via_storage="offsite", keep="7", s3_bucket="backup-b", s3_prefix="p",
                     s3_access_key="AK", s3_secret_key="SK", s3_region="eu-central-1")
    r = web.post(f"/vm-backup-targets/{tid}/nodes", follow_redirects=True)
    assert "Kein Proxmox-Node mit syschecker-Agent" in r.text


def test_hook_in_agent_equals_server():
    from syschecker_server.backuptargets import HOOK_SCRIPT
    assert agent.VZDUMP_HOOK == HOOK_SCRIPT


# -- Agent -----------------------------------------------------------------------------------------------------

def test_agent_refuses_on_proxmox(monkeypatch):
    monkeypatch.setattr(agent, "is_proxmox_node", lambda: True)
    for jtype in ("upgrade", "reboot", "install", "full_upgrade", "network_apply", "user_ensure", "autoremove"):
        st, rc, out, _ = agent.execute_job({"type": jtype, "params": {"packages": ["curl"]}}, None, {}, {})
        assert st == "failed" and "Proxmox-Node" in out, jtype
    monkeypatch.setattr(agent, "is_proxmox_node", lambda: False)
    st, _, out, _ = agent.execute_job({"type": "pve_backup_setup", "params": {}}, None, {}, {})
    assert st == "failed" and "kein Proxmox-Node" in out


@pytest.fixture
def fake_node(tmp_path, monkeypatch):
    monkeypatch.setattr(agent, "is_proxmox_node", lambda: True)
    monkeypatch.setattr(agent, "PVE_HOOK_PATH", str(tmp_path / "lib" / "vzdump-upload.sh"))
    monkeypatch.setattr(agent, "PVE_CONF_DIR", str(tmp_path / "etc" / "vzdump-upload.d"))
    monkeypatch.setattr(agent, "PVE_RCLONE_CONF", str(tmp_path / "etc" / "rclone.conf"))
    monkeypatch.setattr(agent, "PVE_VZDUMP_CONF", str(tmp_path / "vzdump.conf"))
    monkeypatch.setattr(agent, "PVE_VZ_DIR", str(tmp_path / "vz"))
    calls = []

    def run(cmd, timeout=600, env=None, check=False):
        calls.append((list(cmd), dict(env or {})))
        if cmd[:2] == ["pvesm", "status"]:
            return 2, "", "storage does not exist"
        return 0, "", ""
    monkeypatch.setattr(agent, "run", run)
    monkeypatch.setattr(agent.shutil, "which", lambda name: "/usr/bin/" + name)
    return tmp_path, calls


def test_agent_sets_up_restic_with_password(fake_node):
    tmp, calls = fake_node
    p = {"action": "install", "name": "Box", "storage": "stage-sb", "mode": "restic", "keep": 14, "check_days": 7,
         "bwlimit": 6104, "packages": ["restic", "rclone"], "repo": "rclone:syschecker3:/home/restic",
         "rclone": {"name": "syschecker3", "backend": "sftp", "obscure": True,
                    "options": {"host": "u1.your-storagebox.de", "port": "23", "user": "u1", "pass": "x;y $(z)"}},
         "files": {"known_hosts": "[u1.your-storagebox.de]:23 ssh-ed25519 AAAA", "pass": "geheim",
                   "env": "RCLONE_CONFIG=/etc/syschecker/rclone.conf"}}
    st, rc, out, _ = agent.execute_job({"type": "pve_backup_setup", "params": p}, None, {}, {})
    assert st == "success", out
    conf = (tmp / "etc" / "vzdump-upload.d" / "stage-sb.conf").read_text()
    assert "MODE=restic" in conf and "REPO=rclone:syschecker3:/home/restic" in conf and "KEEP=14" in conf
    assert "BWLIMIT=6104" in conf                                       # Bandbreite in KiB/s
    assert "RAW=1" not in conf.splitlines()                             # Rohabbilder nur, wenn eingeschaltet
    for raw, want in (("ja", False), (True, True)):                    # nur echtes true zählt
        st, _, out, _ = agent.execute_job({"type": "pve_backup_setup", "params": dict(p, raw=raw)}, None, {}, {})
        lines = (tmp / "etc" / "vzdump-upload.d" / "stage-sb.conf").read_text().splitlines()
        assert st == "success" and ("RAW=1" in lines) is want, out
    assert oct((tmp / "etc" / "vzdump-upload.d" / "stage-sb.pass").stat().st_mode)[-3:] == "600"
    assert (tmp / "lib" / "vzdump-upload.sh").read_text() == agent.VZDUMP_HOOK
    assert "script: " + str(tmp / "lib" / "vzdump-upload.sh") in (tmp / "vzdump.conf").read_text()
    create = next(c for c, _ in calls if c[:3] == ["rclone", "config", "create"])
    assert "pass=x;y $(z)" in create and "--obscure" in create           # Argument, keine Shell
    assert any(c[:3] == ["pvesm", "add", "dir"] for c, _ in calls)
    assert not any(c[0] == "apt-get" for c, _ in calls)                   # schon installiert: nichts installiert
    restic = [e for c, e in calls if c[0] == "restic"]
    assert restic and restic[0]["RESTIC_PASSWORD_FILE"].endswith("stage-sb.pass")
    assert "Verbindung zu „Box“ ok" in out
    st, _, out2, _ = agent.execute_job({"type": "pve_backup_setup", "params": dict(p, bwlimit=-5)}, None, {}, {})
    assert st == "failed" and "Bandbreite" in out2                                                # ungültige Grenze wird abgelehnt


def test_agent_validates_everything(fake_node):
    base = {"action": "install", "storage": "stage", "mode": "rclone", "packages": ["rclone"], "remote": "x:y",
            "rclone": {"name": "sc1", "backend": "s3", "options": {"region": "eu"}}}
    bad = [dict(base, storage="../etc"), dict(base, mode="shell"), dict(base, packages=["openssh-server"]),
           dict(base, rclone={"name": "sc1", "backend": "s3", "options": {"config_dir": "/"}}),
           dict(base, rclone={"name": "a b", "backend": "s3"}), dict(base, files={"script": "x"}),
           dict(base, files={"env": "PATH=$(id)"}), dict(base, remote="x\ny"),
           dict(base, rclone={"name": "sc1", "raw": "type = s3\n[evil]\ntype = local"})]
    for p in bad:
        st, _, out, _ = agent.execute_job({"type": "pve_backup_setup", "params": p}, None, {}, {})
        assert st == "failed", p


def test_agent_installs_only_missing_tools(fake_node, monkeypatch):
    tmp, calls = fake_node
    have = {"restic"}
    monkeypatch.setattr(agent.shutil, "which", lambda n: "/usr/bin/" + n if n in have else None)

    def run(cmd, timeout=600, env=None, check=False):
        calls.append((list(cmd), dict(env or {})))
        if cmd[0] == "apt-get" and "install" in cmd:
            have.add("rclone")
        return 0, "", ""
    monkeypatch.setattr(agent, "run", run)
    out = []
    agent._pve_install(["restic", "rclone"], out)
    apt = [c for c, _ in calls if c[0] == "apt-get"]
    assert apt == [["apt-get", "-q", "-y", "-o", "DPkg::Lock::Timeout=300", "install", "--no-install-recommends",
                    "rclone"]]
    assert not any("upgrade" in c for c in apt)


def test_fixed_category_without_profile(app, client, web, api):
    """Proxmox-Node: feste Kategorie statt Profil – keins setzbar (Web, API, Agent), keine Profil-Abweichungen."""
    db = app.state.db
    db.save_profile({"name": "basis", "required_packages": "nginx"})
    hid, a = pve_node(client)
    db.execute("UPDATE hosts SET profile = 'basis' WHERE id = ?", (hid,))      # alter Stand vor der Kategorie
    db._migrate()
    assert db.get_host(hid)["profile"] is None
    r = api.patch(f"/api/v1/hosts/{hid}", json={"profile": "basis"})
    assert r.status_code == 400 and "Proxmox-Node" in r.json()["detail"]
    r = web.post(f"/hosts/{hid}/meta", data={"profile": "basis", "tags": "rz"}, follow_redirects=True)
    assert "feste Kategorie ohne Profil" in r.text
    assert db.get_host(hid)["profile"] is None
    rep = make_report("pve1", packages=PVE_PKGS)
    rep["profile"] = "basis"                                                    # Profil aus der Agent-Konfiguration
    assert a.post("/api/v1/agent/report", json=rep).status_code == 200
    host = db.get_host(hid)
    assert host["profile"] is None
    from syschecker_server import drift
    assert drift.profile_drift(db, dict(host, profile="basis")) == []
    page = web.get(f"/hosts/{hid}").text
    assert "nur Abgleich" in page
    assert "Proxmox-Node" in web.get(f"/hosts/{hid}?tab=drift").text


def test_dashboard_without_first_inventory(app, client, web):
    """Gerade aufgenommene Maschine ohne Inventar: „noch kein Inventar“ statt Fragezeichen, zählt nicht als OS."""
    enroll(client, "neu01")
    page = web.get("/dashboard").text
    assert "noch kein Inventar" in page
    assert ">? <" not in page and ">?<" not in page


def test_provisioning_shows_node_and_no_profile_commands(app, web):
    """Aufnehmen: eigener Block „Proxmox-Node“ und ein Linux-Befehl ohne Profil (auch ganz ohne angelegte Profile)."""
    page = web.get("/provisioning").text
    assert 'id="proxmox-node"' in page and "festen Kategorie" in page
    assert "/install.sh?token=" in page and "&amp;profile=" not in page.split('id="proxmox-node"')[1].split("</div>")[0]
    assert "Ohne Profil" in page
