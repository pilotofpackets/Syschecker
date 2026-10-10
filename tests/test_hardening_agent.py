"""Härtung Agent (Review): Eingaben prüfen, Fehler abfangen, keine Symlink-Schleifen."""

import os

import pytest

import syschecker_agent as agent

NET = {"interface": "eth0", "ipv4": {"mode": "static", "address": "10.0.0.5/24", "gateway": "10.0.0.1"},
       "ipv6": {"mode": "off"}, "dns": ["10.0.0.53"], "search": ["firma.lan"]}


def test_validate_net_rejects_injection_and_wrong_types():
    assert agent.validate_net(NET)["ipv4"]["address"] == "10.0.0.5/24"
    for bad in ({"ipv4": {"mode": "static", "address": "10.0.0.5/24\n  up rm -rf /"}},
                {"ipv4": {"mode": "static", "address": "10.0.0.5/24", "gateway": "10.0.0.1\nx"}},
                {"dns": ["10.0.0.53\nDNS=1.1.1.1"]}, {"search": ["a.lan\n[Match]"]},
                {"vlan": "30"}, {"mtu": 100}, {"ipv4": {"mode": "bridge"}}):
        with pytest.raises(ValueError):
            agent.validate_net(dict(NET, **bad))


def test_apply_network_validates_before_touching_files(monkeypatch):
    touched = []
    monkeypatch.setattr(agent, "_backup_net", lambda b: touched.append(b) or {"files": {}})
    rc, _, err = agent.apply_network(dict(NET, vlan="x"), {}, {}, backend="netplan", confirm=lambda: True)
    assert rc == 2 and "Ungültige Netzwerk-Parameter" in err and touched == []


def test_execute_job_never_raises():
    class B:
        name = "apt"
    for params in ({"delay_minutes": None}, {"groups": [1], "name": "x"}, {"ssh_keys": [None], "name": "x"}):
        for jtype in ("reboot", "user_ensure"):
            status, rc, out, after = agent.execute_job({"id": 1, "type": jtype, "params": params}, B(), {}, {})
            assert status in ("success", "failed")


def test_ssh_key_and_cron_schedule_newlines(tmp_path):
    key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl"
    with pytest.raises(ValueError):
        agent.validate_user_params({"name": "kunde", "ssh_keys": [key + " x\n# <<< syschecker <<<"]})
    with pytest.raises(ValueError):
        agent.validate_user_params({"name": "kunde", "ssh_keys": ["ssh-ed25519\n" + key.split()[1]]})
    assert agent.valid_cron_schedule(" ".join("0 3 * *\n*".split()))


def test_cert_search_survives_symlink_loops(tmp_path):
    d = tmp_path / "a" / "b"
    d.mkdir(parents=True)
    os.symlink("..", d / "up")
    os.symlink("../..", d / "up2")
    (d / "x.crt").write_text("x")
    assert agent._walk_glob(str(tmp_path) + "/**/*.crt") == [str(d / "x.crt")]


def test_mount_unescape():
    assert agent._unescape_mount("/mnt/meine\\040platte") == "/mnt/meine platte"
