"""Warten auf Proxmox-Aufgaben: kurze Aussetzer (z. B. Firewall-State gelöscht) aushalten, aber nie endlos warten."""

import pytest

from syschecker_server import proxmox


class Flaky(proxmox.ProxmoxClient):
    def __init__(self, fails):
        self.fails, self.calls = fails, 0

    def request(self, method, path, data=None):
        self.calls += 1
        if self.fails is None or self.calls <= self.fails:
            raise proxmox.ProxmoxError("Proxmox nicht erreichbar: [Errno 104] Connection reset by peer")
        return {"status": "stopped", "exitstatus": "OK"}


def test_short_outage_is_tolerated(monkeypatch):
    monkeypatch.setattr(proxmox.time, "sleep", lambda s: None)
    c = Flaky(3)
    c.wait_task("pve1", "UPID:pve1:x", timeout=60)              # drei Aussetzer, dann fertig: kein Fehler
    assert c.calls == 4


def test_long_outage_gives_up_with_clear_message(monkeypatch):
    clock = [1000.0]
    monkeypatch.setattr(proxmox.time, "time", lambda: clock[0])
    monkeypatch.setattr(proxmox.time, "sleep", lambda s: clock.__setitem__(0, clock[0] + s))
    c = Flaky(None)                                               # dauerhaft weg
    with pytest.raises(proxmox.ProxmoxError) as e:
        c.wait_task("pve1", "UPID:pve1:x", timeout=6 * 3600)
    assert "seit 5 min nicht erreichbar" in str(e.value) and "läuft dort womöglich weiter" in str(e.value)
    assert clock[0] - 1000 < 400                                  # nach gut 5 Minuten, nicht erst nach 6 Stunden


def test_other_errors_are_not_retried(monkeypatch):
    class Denied(proxmox.ProxmoxClient):
        def __init__(self):
            self.calls = 0

        def request(self, method, path, data=None):
            self.calls += 1
            raise proxmox.ProxmoxError("Proxmox GET /x: HTTP 403 Permission check failed")
    c = Denied()
    with pytest.raises(proxmox.ProxmoxError, match="403"):
        c.wait_task("pve1", "UPID:pve1:x", timeout=60)
    assert c.calls == 1
