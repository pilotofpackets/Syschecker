"""Neue VM ohne Netz (VLAN fehlt): Firstboot wartet ohne Zeitlimit, Gateway wird vorher geprüft."""

import yaml

from syschecker_server import pinger, proxmox

REAL_GATEWAY_ANSWERS = proxmox.gateway_answers          # conftest ersetzt die Prüfung für alle anderen Tests


def test_snippet_waits_and_survives_reboot():
    d = yaml.safe_load(proxmox.firstboot_snippet("https://sc.lan:8000"))
    files = {f["path"]: f["content"] for f in d["write_files"]}
    script = files["/usr/local/sbin/syschecker-firstboot"]
    unit = files["/etc/systemd/system/syschecker-firstboot.service"]
    assert "while :; do" in script and '"$U/healthz"' in script and "Versuch $i/10" not in script
    assert "syschecker-firstboot v2" in script and "syschecker-wait" in script and 'touch "$DONE"' in script
    assert "ConditionPathExists=!/var/lib/syschecker/firstboot.done" in unit and "WantedBy=multi-user.target" in unit
    assert "systemctl enable syschecker-firstboot.service" in d["runcmd"][0][2]


def test_gateway_warning(monkeypatch):
    plan = {"network": {"vlan": 38, "ipv4": {"mode": "static", "address": "10.20.38.1/24", "gateway": "10.20.38.254"}}}
    monkeypatch.setattr(proxmox, "gateway_answers", REAL_GATEWAY_ANSWERS)
    monkeypatch.setattr(pinger, "detect_method", lambda: "ping")
    monkeypatch.setattr(pinger, "ping", lambda addr, method, timeout=1.0: None)
    w = proxmox.gateway_warning(plan)
    assert "10.20.38.254" in w and "VLAN 38" in w
    monkeypatch.setattr(pinger, "ping", lambda addr, method, timeout=1.0: 0.4)
    assert proxmox.gateway_warning(plan) == ""
    assert proxmox.gateway_warning({"network": {"ipv4": {"mode": "dhcp"}}}) == ""


def test_firstboot_report_wait_and_old_snippet(app, client):
    db = app.state.db
    db.execute("INSERT INTO host_plans(hostname, method, plan_json, status, created_by, created_at, updated_at, log, "
               "enroll_token) VALUES('lxfrs01', 'proxmox', '{\"hostname\": \"lxfrs01\"}', 'installiert', 'admin', 1, 1, "
               "'', 'pl_test123')")
    body = "syschecker-firstboot v2\nsyschecker-wait 47\neth0 UP 10.20.38.1/24\ndefault via 10.20.38.254 dev eth0\n"
    assert client.post("/provision/firstboot?token=pl_test123&step=start", content=body).status_code == 200
    log = db.one("SELECT log FROM host_plans WHERE hostname = 'lxfrs01'")["log"]
    assert "hat 47 min auf das Netz gewartet" in log and "veraltet" not in log
    client.post("/provision/firstboot?token=pl_test123&step=start", content="eth0 UP 10.20.38.1/24\n")
    assert "Firstboot-Snippet auf dem Proxmox-Node ist veraltet" in \
        db.one("SELECT log FROM host_plans WHERE hostname = 'lxfrs01'")["log"]
