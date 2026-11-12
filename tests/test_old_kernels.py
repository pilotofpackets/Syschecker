"""Neue Maschine: nach Update und Neustart alte Kernel entfernen – erst, wenn der neue Kernel läuft."""

import time

import syschecker_agent as agent
from conftest import enroll, make_report
from fastapi.testclient import TestClient

DPKG = ("linux-image-6.8.0-45-generic\tii \nlinux-modules-6.8.0-45-generic\tii \nlinux-headers-6.8.0-45\tii \n"
        "linux-image-6.8.0-49-generic\tii \nlinux-modules-6.8.0-49-generic\tii \nlinux-image-generic\tii \n"
        "linux-firmware\tii \nlinux-image-6.8.0-31-generic\trc \n")


def _backend(monkeypatch, release):
    calls = []

    def run(cmd, timeout=600, env=None, check=False):
        calls.append(cmd)
        if cmd[0] == "dpkg-query":
            return 0, DPKG, ""
        return 0, "ok\n", ""
    monkeypatch.setattr(agent, "run", run)
    monkeypatch.setattr(agent.platform, "release", lambda: release)
    return agent.AptBackend(), calls


def test_apt_removes_only_older_kernels_after_reboot(monkeypatch):
    b, calls = _backend(monkeypatch, "6.8.0-49-generic")                # neuer Kernel läuft
    rc, out, _ = b.remove_old_kernels()
    purge = next(c for c in calls if "purge" in c)
    assert rc == 0 and purge[-3:] == ["linux-headers-6.8.0-45", "linux-image-6.8.0-45-generic",
                                      "linux-modules-6.8.0-45-generic"]
    assert not any("49" in p or p in ("linux-image-generic", "linux-firmware") for p in purge[purge.index("purge"):])
    assert any("autoremove" in c for c in calls) and "Alte Kernel entfernt (6.8.0-45)" in out


def test_apt_keeps_everything_before_reboot(monkeypatch):
    b, calls = _backend(monkeypatch, "6.8.0-45-generic")                # Neustart steht noch aus
    rc, out, _ = b.remove_old_kernels()
    assert rc == 0 and "nicht der neueste" in out and not any("purge" in c or "autoremove" in c for c in calls)
    assert agent.kernel_abi("linux-hwe-6.8-headers-6.8.0-45") == "6.8.0-45" and agent.kernel_abi("linux-firmware") == ""


def test_cleanup_job_waits_for_reboot(app, client):
    db = app.state.db
    creds = enroll(client, "neu02")
    hid = creds["host_id"]
    a = TestClient(app)
    a.headers["Authorization"] = f"Bearer {creds['agent_token']}"
    rep = make_report("neu02")
    a.post("/api/v1/agent/report", json=rep)
    rid = db.create_job(hid, "reboot", {"delay_minutes": 1}, created_by="bauplan", immediate=True)
    cid = db.create_job(hid, "autoremove", {"old_kernels": True, "after_reboot_job": rid}, created_by="bauplan",
                        immediate=True)
    fid = db.create_job(hid, "reboot", {"delay_minutes": 1, "only_if_required": True, "after_job": cid},
                        created_by="bauplan", immediate=True)
    assert [j["id"] for j in a.get("/api/v1/agent/jobs").json()["jobs"]] == [rid]       # erst der Neustart
    a.post(f"/api/v1/agent/jobs/{rid}", json={"status": "success", "exit_code": 0, "output": "Neustart in 1 min"})
    assert a.get("/api/v1/agent/jobs").json()["jobs"] == []                            # noch nicht neu gebootet
    time.sleep(1.1)
    rep["boot_time"] = int(time.time())
    rep.setdefault("system", {})["boot_time"] = int(time.time())
    a.post("/api/v1/agent/report", json=rep)
    facts = db.get_host(hid)["facts"]
    if not facts.get("boot_time"):                                                    # Aufbau des Berichts unbekannt
        db.execute("UPDATE hosts SET facts_json = json_set(facts_json, '$.boot_time', ?) WHERE id = ?",
                   (int(time.time()), hid))
    assert [j["id"] for j in a.get("/api/v1/agent/jobs").json()["jobs"]] == [cid]       # jetzt aufräumen
    assert a.get("/api/v1/agent/jobs").json()["jobs"] == []                            # Neustart erst danach
    a.post(f"/api/v1/agent/jobs/{cid}", json={"status": "success", "exit_code": 0, "output": "aufgeräumt"})
    assert [j["id"] for j in a.get("/api/v1/agent/jobs").json()["jobs"]] == [fid]       # bei Bedarf neu starten
