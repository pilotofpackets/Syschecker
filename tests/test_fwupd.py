"""fwupd-refresh auf VMs: tägliche Firmware-Liste, auf VMs sinnlos und oft fehlgeschlagen – abschalten, nicht melden."""

import syschecker_agent as agent
from conftest import enroll, make_report
from fastapi.testclient import TestClient
from syschecker_server import drift


def _runner(virt="kvm", installed=True):
    calls = []

    def run(cmd, timeout=60):
        calls.append(cmd)
        if cmd[0] == "systemd-detect-virt":
            return (0, virt + "\n", "") if virt != "none" else (1, "none\n", "")
        if cmd[:2] == ["systemctl", "list-unit-files"]:
            return 0, ("fwupd-refresh.timer enabled enabled\n" if installed else ""), ""
        return 0, "", ""
    return run, calls


def test_agent_disables_fwupd_on_vm_only():
    run, calls = _runner("kvm")
    rc, out, _ = agent.linux_harden({"actions": ["fwupd_off"]}, run_cmd=run)
    assert rc == 0 and "abgeschaltet" in out
    assert ["systemctl", "disable", "--now", "fwupd-refresh.timer"] in calls
    assert ["systemctl", "reset-failed", "fwupd-refresh.service"] in calls
    run, calls = _runner("none")
    rc, out, _ = agent.linux_harden({"actions": ["fwupd_off"]}, run_cmd=run)
    assert "echte Hardware" in out and not any("disable" in c for c in calls)
    run, calls = _runner("kvm", installed=False)
    assert "nicht installiert" in agent.linux_harden({"actions": ["fwupd_off"]}, run_cmd=run)[1]


def test_fwupd_failure_on_vm_is_harmless(app, client, api, web):
    db = app.state.db
    creds = enroll(client, "lxws02")
    hid = creds["host_id"]
    a = TestClient(app)
    a.headers["Authorization"] = f"Bearer {creds['agent_token']}"
    rep = make_report("lxws02")
    rep.setdefault("hardware", {})["virtualization"] = "kvm"
    rep["failed_units"] = ["fwupd-refresh.service"]
    rep["services"] = [{"name": "fwupd-refresh", "enabled": "static", "preset": "", "active": "failed", "sub": "failed"}]
    a.post("/api/v1/agent/report", json=rep)
    host = db.get_host(hid)
    if not drift.is_vm(host):                                         # Aufbau des Berichts: Fakten direkt setzen
        db.execute("UPDATE hosts SET facts_json = json_set(facts_json, '$.hardware.virtualization', 'kvm') "
                   "WHERE id = ?", (hid,))
    msgs = [i["message"] for i in api.get(f"/api/v1/hosts/{hid}").json()["issues"]]
    assert not any("fehlgeschlagen" in m for m in msgs), msgs
    assert drift.harmless_failed_unit({"id": hid}, "fwupd-refresh.service", db)        # auch ohne Fakten (Liste)
    page = web.get(f"/hosts/{hid}").text
    assert "fwupd-refresh.service" not in page                         # auf VMs nicht als Fehler angezeigt
    assert api.get(f"/api/v1/hosts/{hid}").json()["facts"]["failed_units"] == []   # auch nicht in der App
    # automatisch abschalten, sobald der Agent die Aktion kennt – nur einmal
    rep["agent_version"] = "0.11.17"
    a.post("/api/v1/agent/report", json=rep)
    a.post("/api/v1/agent/report", json=rep)
    auto = db.query("SELECT params_json, created_by FROM jobs WHERE host_id = ? AND created_by = 'automatisch'", (hid,))
    assert len(auto) == 1 and "fwupd_off" in auto[0]["params_json"]
    # von Hand (Fix-Knopf) geht es weiterhin
    r = web.post(f"/hosts/{hid}/fix", data={"key": "linux:fwupd_off"}, follow_redirects=False)
    job = db.get_job(int(r.headers["location"].rsplit("/", 1)[1]))
    assert job["type"] == "linux_harden" and job["params"]["actions"] == ["fwupd_off"]
    assert job["params"]["min_agent"] == "0.11.17"
    # echte Hardware: weiterhin gemeldet
    db.execute("UPDATE hosts SET facts_json = json_set(facts_json, '$.hardware.virtualization', 'none') WHERE id = ?",
               (hid,))
    assert not drift.harmless_failed_unit(db.get_host(hid), "fwupd-refresh.service")
