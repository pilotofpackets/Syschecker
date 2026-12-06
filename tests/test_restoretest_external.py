"""Wiederherstellungstest von einem externen Ziel: ein Proxmox-Node mit Agent holt den neuesten Stand in die
Zwischenablage (Auftrag pve_restore_fetch), daraus entsteht die Test-VM, danach wird die Datei wieder gelöscht."""

import os
import sys

from syschecker_server import backuptargets, restoretest, vmpolicy, vms
from test_pve_nodes import pve_node
from test_vmpolicy import add_target, pve  # noqa: F401 – Fixture

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "agent"))
import syschecker_agent as agent  # noqa: E402

NAME = "vzdump-qemu-100-2026_11_10-01_30_00.vma"
TNAME = "vzdump-qemu-100-1970_01_01-00_00_00.vma"          # Test-Name des Agents ab 0.11.29


def setup(app, web, client, version="0.11.23"):
    db = app.state.db
    vms.sync_all(db, details=True)
    tid = add_target(web, name="Box", type="restic", via_storage="box-up", keep="7",
                     restic_repo="s3:https://s3.example/b", encrypt_pass="ein-langes-passwort")
    backuptargets.save_inventory(db, tid, [
        {"vmid": 100, "id": "a1b2c3d4", "ts": 1794700000, "name": NAME, "path": "/var/lib/vz/box-up/dump/" + NAME,
         "size": 4096, "kind": "qemu"},
        {"vmid": 100, "id": "00ff00ff", "ts": 1794600000, "name": NAME.replace("11_10", "11_09"), "size": 4096}])
    hid, a = pve_node(client, version=version)
    return db, tid, hid, a


def mark_set_up(db, tid, hid):
    from syschecker_server import pvenodes
    t = backuptargets.get(db, tid)
    for jid in pvenodes.apply(db, t, "admin", [hid]):
        db.execute("UPDATE jobs SET status = 'success', finished_at = 1 WHERE id = ?", (jid,))


def plan(db, tid):
    data = vmpolicy.clean({"name": "Extern-Test", "kind": "restore_test", "target": "all", "days": "1234567",
                           "time": "05:00", "enabled": "1", "restore_storage": "local-lvm", "restore_count": "1",
                           "restore_timeout": "60", "restore_source": str(tid)}, db)
    return db.one("SELECT * FROM vm_policies WHERE id = ?", (vmpolicy.save(db, data),))


def test_external_restore_test_fetches_tests_and_cleans_up(app, web, client, pve, monkeypatch):  # noqa: F811
    db, tid, hid, a = setup(app, web, client)
    mark_set_up(db, tid, hid)
    monkeypatch.setattr(restoretest, "_sleep", lambda s: None)
    seen = {}

    def agent_does_it(db_, jid, timeout=0):
        # der Auftrag wird an den Agent des Nodes ausgeliefert (geschützter Node: ausdrücklich erlaubt)
        got = a.get("/api/v1/agent/jobs").json()["jobs"]
        job = next(j for j in got if j["id"] == jid)
        seen.update(job)
        assert db_.one("SELECT COUNT(*) AS n FROM cleanup_items WHERE kind = 'fetched_file'")["n"] == 1  # vorgemerkt
        pve.volumes["box-up"] = [f"box-up:backup/{TNAME}"]
        a.post(f"/api/v1/agent/jobs/{jid}", json={"status": "success", "exit_code": 0,
                                                    "output": f"syschecker-fetch: OK {TNAME} 4096 (vom Ziel geholt)\n"})
        return db_.get_job(jid)
    monkeypatch.setattr(restoretest, "_wait_job", agent_does_it)
    p = plan(db, tid)
    assert p["restore_source"] == tid and "Extern-Test" in backuptargets.used_by(db, tid)
    res = vmpolicy.run(db, p)
    assert res == (1, 0), db.query("SELECT message FROM vm_restore_tests")
    assert seen["type"] == "pve_restore_fetch" and seen["params"]["storage"] == "box-up"
    assert seen["params"]["item"]["id"] == "a1b2c3d4" and seen["params"]["min_agent"] == "0.11.23"   # neuester Stand
    assert "geheim" not in str(seen) and "passwort" not in str(seen)               # keine Zugangsdaten im Auftrag
    volid = f"box-up:backup/{TNAME}"
    assert pve.restores[-1]["archive"] == volid
    assert pve.deleted_volumes == [volid] and pve.volumes["box-up"] == []           # geholte Datei wieder weg …
    assert db.one("SELECT COUNT(*) AS n FROM cleanup_items")["n"] == 0             # … nachgeprüft: keine Reste
    out = db.one("SELECT output FROM tasks ORDER BY id DESC LIMIT 1")["output"]
    assert "nachgeprüft – Test-VM" in out and "nachgeprüft, liegt nicht mehr auf box-up" in out
    t = db.one("SELECT * FROM vm_restore_tests")
    assert t["ok"] == 1 and "von „Box“ über pve1" in t["message"] and t["volid"] == volid
    page = web.get("/vm-policies").text
    assert "von Box" in page


def test_external_restore_test_without_node_or_old_agent(app, web, client, pve, monkeypatch):  # noqa: F811
    db, tid, hid, a = setup(app, web, client, version="0.11.22")
    monkeypatch.setattr(restoretest, "_sleep", lambda s: None)
    p = plan(db, tid)
    assert vmpolicy.run(db, p) == (0, 1)                                            # Ziel auf keinem Node eingerichtet
    assert "Kein Proxmox-Node" in db.one("SELECT message FROM vm_restore_tests ORDER BY id DESC")["message"]
    page = web.get("/vm-policies").text                                             # direkt behebbar
    assert f'action="/vm-backup-targets/{tid}/nodes"' in page and "Beheben: auf allen Nodes einrichten" in page
    # „Beheben“ geklickt: zeigt den Stand der Einrichtung statt weiter denselben Knopf
    from syschecker_server import pvenodes
    jid = pvenodes.apply(db, backuptargets.get(db, tid), "admin", [hid])[0]
    page = web.get("/vm-policies").text
    assert "Einrichtung auf" in page and f"Job #{jid}" in page and "Beheben: auf allen Nodes einrichten" not in page
    db.execute("UPDATE jobs SET status = 'failed', finished_at = 1, output = 'rclone: Anmeldung abgelehnt' "
               "WHERE id = ?", (jid,))
    page = web.get("/vm-policies").text
    assert "Einrichtung fehlgeschlagen" in page and "rclone: Anmeldung abgelehnt" in page
    assert "Beheben: auf allen Nodes einrichten" in page                            # erneut versuchen
    mark_set_up(db, tid, hid)
    page = web.get("/vm-policies").text                                             # eingerichtet: Test wiederholen
    assert "behoben" in page and f'action="/vm-policies/{p["id"]}/run"' in page and "Test jetzt wiederholen" in page
    assert "Beheben: auf allen Nodes einrichten" not in page
    monkeypatch.setattr(restoretest, "_wait_job", lambda db_, jid, timeout=0: (a.get("/api/v1/agent/jobs"),
                                                                                db_.get_job(jid))[1])
    assert vmpolicy.run(db, p) == (0, 1)                                            # Agent zu alt: Job scheitert
    msg = db.one("SELECT message FROM vm_restore_tests ORDER BY id DESC")["message"]
    assert "zu alt" in msg and "0.11.23" in msg and not pve.deleted_volumes
    # Quelle muss extern sein
    pbs = add_target(web, name="PBS", type="pve", storage="pbs")
    import pytest
    with pytest.raises(ValueError):
        vmpolicy.clean({"name": "x", "kind": "restore_test", "target": "all", "days": "1", "time": "05:00",
                        "restore_source": str(pbs)}, db)


def test_agent_fetch_checks_space_and_writes_one_file(tmp_path, monkeypatch):
    monkeypatch.setattr(agent, "PVE_CONF_DIR", str(tmp_path / "conf"))
    (tmp_path / "conf").mkdir()
    (tmp_path / "conf" / "box-up.conf").write_text("MODE=restic\nREPO='s3:https://s3.example/b'\nKEEP=7\n"
                                                   "PASSFILE=/etc/x.pass\n")
    dump = tmp_path / "dump"
    calls = []

    def run(cmd, timeout=600, env=None, check=False):
        calls.append(list(cmd))
        if cmd[:2] == ["pvesm", "path"]:
            return 0, str(dump / cmd[2].split("/", 1)[1]) + "\n", ""
        return 0, "", ""
    monkeypatch.setattr(agent, "run", run)
    fake_bin = tmp_path / "bin"
    fake_bin.mkdir()
    # restic restore <id> --target <dir>: legt die Datei unter ihrem Pfad im Ziel-Verzeichnis an
    (fake_bin / "restic").write_text(
        "#!/bin/bash\necho \"$@\" > %s\nd=\"$4/var/lib/vz/box-up/dump\"\nmkdir -p \"$d\"\n"
        "printf 'VMA-DATEN' > \"$d/%s\"\n" % (tmp_path / "args", NAME))
    (fake_bin / "restic").chmod(0o755)
    monkeypatch.setenv("PATH", f"{fake_bin}:{os.environ['PATH']}")
    item = {"id": "a1b2c3d4", "name": NAME, "path": "/var/lib/vz/box-up/dump/" + NAME, "size": 9}
    monkeypatch.setattr(agent, "PVE_FETCH_RESERVE", 0)
    monkeypatch.setattr(agent, "PVE_FETCH_RESERVE_PCT", 0)
    dump.mkdir(exist_ok=True)
    (dump / NAME).write_bytes(b"LOKALE-KOPIE")            # lokale Kopie desselben Stands liegt schon da
    rc, out, _ = agent.pve_restore_fetch({"storage": "box-up", "item": item})
    assert rc == 0 and out.startswith(f"syschecker-fetch: OK {TNAME} 9 (vom Ziel geholt)")
    assert (dump / TNAME).read_bytes() == b"VMA-DATEN" and not list(dump.glob(".syschecker-fetch*"))
    assert (dump / NAME).read_bytes() == b"LOKALE-KOPIE"   # echte Sicherung unangetastet – trotzdem vom Ziel geholt
    args = (tmp_path / "args").read_text().split()
    assert args[:3] == ["restore", "a1b2c3d4", "--target"] and args[3].startswith(str(dump))   # parallel, nicht dump
    # Rest eines abgebrochenen Tests (gleicher Test-Name): wird ersetzt, nicht benutzt
    (dump / TNAME).write_bytes(b"ALT")
    agent.pve_restore_fetch({"storage": "box-up", "item": item})
    assert (dump / TNAME).read_bytes() == b"VMA-DATEN"
    # zu wenig Platz: nichts holen
    (dump / TNAME).unlink()
    monkeypatch.setattr(agent, "PVE_FETCH_RESERVE_PCT", 100)
    import pytest
    with pytest.raises(RuntimeError, match="zu wenig Platz"):
        agent.pve_restore_fetch({"storage": "box-up", "item": item})
    assert not (dump / TNAME).exists()
    # ungültige Namen und Stände werden abgelehnt
    for bad in ({"storage": "../etc", "item": item}, {"storage": "box-up", "item": dict(item, name="x; rm -rf /")},
                {"storage": "box-up", "item": dict(item, id="--option")}):
        with pytest.raises((ValueError, RuntimeError)):
            agent.pve_restore_fetch(bad)
    # nicht eingerichtetes Ziel
    with pytest.raises(ValueError, match="nicht eingerichtet"):
        agent.pve_restore_fetch({"storage": "andere", "item": item})


def test_agent_allows_fetch_only_on_proxmox_node(monkeypatch):
    monkeypatch.setattr(agent, "is_proxmox_node", lambda: False)
    st, _, out, _ = agent.execute_job({"type": "pve_restore_fetch", "params": {}}, None, {}, {})
    assert st == "failed" and "kein Proxmox-Node" in out
    assert "pve_restore_fetch" in agent.PVE_ALLOWED_JOBS


def test_agent_fetch_reassembles_raw_images(tmp_path, monkeypatch):
    """Rohabbilder: restic restore in ein eigenes Verzeichnis, vma create setzt die .vma-Datei zusammen, das
    Verzeichnis ist danach weg. Platz: Platten und .vma-Datei."""
    import pytest
    monkeypatch.setattr(agent, "PVE_CONF_DIR", str(tmp_path / "conf"))
    (tmp_path / "conf").mkdir()
    (tmp_path / "conf" / "box-up.conf").write_text("MODE=restic\nREPO='s3:https://s3.example/b'\nKEEP=7\n"
                                                   "PASSFILE=/etc/x.pass\n")
    dump = tmp_path / "dump"
    dump.mkdir()
    raw_name = NAME.replace(".vma", ".raw")
    path = "/var/lib/vz/box-up/dump/" + raw_name
    vma_calls = []

    def run(cmd, timeout=600, env=None, check=False):
        if cmd[:2] == ["pvesm", "path"]:
            return 0, str(dump / cmd[2].split("/", 1)[1]) + "\n", ""
        if cmd[-2:] == ["restore", "--help"]:
            return 0, "  --sparse   restore files as sparse\n", ""
        if "vma" in cmd and "create" in cmd:
            vma_calls.append(cmd[cmd.index("vma"):])
            open(cmd[cmd.index("create") + 1], "wb").write(b"NEUE-VMA")
            return 0, "", ""
        return 0, "", ""
    monkeypatch.setattr(agent, "run", run)
    fake_bin = tmp_path / "bin"
    fake_bin.mkdir()
    (fake_bin / "restic").write_text(
        "#!/bin/bash\necho \"$@\" > %s\nt=\"$4\"\nd=\"$t%s\"\nmkdir -p \"$d\"\n"
        "echo conf > \"$d/qemu-server.conf\"\necho fw > \"$d/qemu-server.fw\"\n"
        "head -c 100 /dev/zero > \"$d/disk-drive-scsi0.raw\"\nhead -c 100 /dev/zero > \"$d/disk-drive-efidisk0.raw\"\n"
        % (tmp_path / "args", path))
    (fake_bin / "vma").write_text("#!/bin/bash\nexit 0\n")
    for b in fake_bin.iterdir():
        b.chmod(0o755)
    monkeypatch.setenv("PATH", f"{fake_bin}:{os.environ['PATH']}")
    monkeypatch.setattr(agent, "PVE_FETCH_RESERVE", 0)
    monkeypatch.setattr(agent, "PVE_FETCH_RESERVE_PCT", 0)
    item = {"id": "a1b2c3d4", "name": raw_name, "path": path, "size": 9, "raw": True}
    rc, out, _ = agent.pve_restore_fetch({"storage": "box-up", "item": item})
    assert rc == 0 and out.startswith(f"syschecker-fetch: OK {TNAME} 8 (vom Ziel geholt, aus Rohabbildern")
    assert (dump / TNAME).read_bytes() == b"NEUE-VMA"
    assert list(dump.iterdir()) == [dump / TNAME]                         # kein Arbeitsverzeichnis übrig
    args = (tmp_path / "args").read_text().split()
    assert args[:2] == ["restore", "a1b2c3d4"] and "--sparse" in args
    v = vma_calls[0]
    assert v[2] == str(dump / (".syschecker-fetch-%d" % os.getpid())) and v.count("-c") == 2
    assert [a.split("=")[0] for a in v if "=" in a] == ["drive-efidisk0", "drive-scsi0"]
    # vma fehlt: klarer Fehler, nichts bleibt liegen
    (fake_bin / "vma").unlink()
    (dump / TNAME).unlink()
    with pytest.raises(RuntimeError, match="vma fehlt"):
        agent.pve_restore_fetch({"storage": "box-up", "item": item})
    assert list(dump.iterdir()) == []
