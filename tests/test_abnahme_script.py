"""tools/abnahme.py mit nachgebauter syschecker-API: alle Schritte laufen durch, Fehler werden sauber gemeldet."""

import importlib.util
import io
import pathlib

ROOT = pathlib.Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("abnahme", ROOT / "tools" / "abnahme.py")
abn = importlib.util.module_from_spec(spec)
spec.loader.exec_module(abn)


class FakeApi:
    def __init__(self, fail_setup=False):
        self.jobs, self.calls, self.fail_setup = {}, [], fail_setup
        self.next_id = 100

    def call(self, method, path, body=None, timeout=60):
        self.calls.append((method, path))
        if path == "/api/v1/about":
            return {"server": {"version": "0.13.0"}, "linux_agent": {"version": "0.11.19"}}
        if path == "/api/v1/proxmox/clusters":
            return [{"id": 1, "name": "Test"}]
        if path.endswith("/test"):
            return {"ok": True}
        if path == "/api/v1/plans" and method == "POST":
            return {"plan_id": 7}
        if path == "/api/v1/plans/7":
            return {"status": "verbunden", "host_id": "h1", "log": "10:00:00 Klone Template\n",
                    "plan": {"proxmox": {"vmid": 105}}}
        if path.startswith("/api/v1/jobs?host_id="):
            return [{"id": 1, "type": "full_upgrade", "status": "failed" if self.fail_setup else "success"},
                    {"id": 2, "type": "reboot", "status": "success"}]
        if path == "/api/v1/hosts/h1":
            return {"status": "online", "agent_version": "0.11.19", "issues": []}
        if path == "/api/v1/hosts/h1/jobs":
            self.next_id += 1
            self.jobs[self.next_id] = {"type": body["type"], "polls": 0, "cancelled": False}
            return {"job_id": self.next_id}
        if path.startswith("/api/v1/jobs/") and path.endswith("/cancel"):
            self.jobs[int(path.split("/")[4])]["cancelled"] = True
            return {"ok": True}
        if path.startswith("/api/v1/jobs/"):
            j = self.jobs[int(path.split("/")[4])]
            j["polls"] += 1
            if j["cancelled"]:
                return {"status": "cancelled"}
            if j["type"] == "verify":
                return {"status": "running", "heartbeat_at": 1} if j["polls"] < 4 else \
                    {"status": "failed", "output": "[syschecker] Ergebnis nicht angekommen"}
            return {"status": "success"}
        if path.endswith("/actions"):
            return {"ok": True}
        if path == "/api/v1/vm-policies" and method == "POST":
            return {"id": 3}
        if path.endswith("/run"):
            return {"ok": True}
        if path == "/api/v1/vm-policies/3/runs":
            return [{"ok": 1, "message": "pbs (letzte 1); Box (letzte 1)"}]
        if "/vm-backup-targets/9/items" in path:
            return {"items": [{"id": "abc", "restore_commands": "restic restore abc --target /"}]}
        if method == "DELETE":
            return {"ok": True}
        raise AssertionError((method, path))

    get = lambda self, p, **k: self.call("GET", p, **k)              # noqa: E731
    post = lambda self, p, b=None, **k: self.call("POST", p, b or {}, **k)  # noqa: E731
    delete = lambda self, p, **k: self.call("DELETE", p, **k)        # noqa: E731


def args(**kw):
    base = dict(cluster=1, profile="ubuntu", hostname="abntest", ip="10.0.0.5/24", gateway="10.0.0.1", dns=None,
                vlan="38", node=None, template=None, bridge=None, storage=None, target1="2", target2="9",
                skip_reboot=False, keep=False, build_timeout=1, setup_timeout=1, backup_timeout=1)
    base.update(kw)
    return type("A", (), base)


def test_all_steps_pass(monkeypatch):
    monkeypatch.setattr(abn.time, "sleep", lambda s: None)
    api, out = FakeApi(), io.StringIO()
    assert abn.Abnahme(args(), api, out).run() is True
    text = out.getvalue()
    assert "8 von 8 Schritten bestanden" in text and "│ 10:00:00 Klone Template" in text
    assert ("DELETE", "/api/v1/proxmox/vms/1/105?confirm_name=abntest&delete_host=true") in api.calls


def test_failure_is_reported(monkeypatch):
    monkeypatch.setattr(abn.time, "sleep", lambda s: None)
    out = io.StringIO()
    assert abn.Abnahme(args(target1=None, skip_reboot=True), FakeApi(fail_setup=True), out).run() is False
    assert "✗ 3 Einrichtung komplett" in out.getvalue() and "#1 full_upgrade" in out.getvalue()
