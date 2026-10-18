"""SSH-Push gegen einen echten sshd: Server-Schlüssel abrufen und pinnen, Anmeldung mit dem syschecker-Schlüssel,
Einmal-Token mit Rolle Client, Sperre für fremde Geräte."""

import os
import shutil
import socket
import subprocess
import time

import pytest

from syschecker_server import push


def _free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@pytest.fixture
def sshd(app, tmp_path):
    if not (shutil.which("ssh") and os.path.exists("/usr/sbin/sshd") and os.geteuid() == 0):
        pytest.skip("sshd/ssh fehlen oder nicht root")
    os.makedirs("/run/sshd", exist_ok=True)
    subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(tmp_path / "host")], check=True)
    (tmp_path / "authorized_keys").write_text(push.keypair(app.state.db)[1] + "\n")
    port = _free_port()
    (tmp_path / "sshd_config").write_text(
        f"Port {port}\nListenAddress 127.0.0.1\nHostKey {tmp_path / 'host'}\nPidFile {tmp_path / 'sshd.pid'}\n"
        f"AuthorizedKeysFile {tmp_path / 'authorized_keys'}\nPermitRootLogin prohibit-password\n"
        "PasswordAuthentication no\nKbdInteractiveAuthentication no\nUsePAM no\nStrictModes no\n")
    proc = subprocess.Popen(["/usr/sbin/sshd", "-D", "-e", "-f", str(tmp_path / "sshd_config")],
                            stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
    for _ in range(50):
        try:
            socket.create_connection(("127.0.0.1", port), timeout=0.2).close()
            break
        except OSError:
            if proc.poll() is not None:
                pytest.skip(f"sshd startet nicht: {proc.stderr.read()[-300:]!r}")
            time.sleep(0.1)
    host_pub = (tmp_path / "host.pub").read_text().split()
    yield {"port": port, "host_key": f"{host_pub[0]} {host_pub[1]}"}
    proc.terminate()
    proc.wait(5)


def wait_done(db, pid, timeout=30):
    for _ in range(timeout * 10):
        row = db.one("SELECT * FROM client_pushes WHERE id = ?", (pid,))
        if row["status"] != "running":
            return row
        time.sleep(0.1)
    raise AssertionError("Push läuft noch")


def test_hostkey_and_run(app, sshd):
    keys = push.host_keys("127.0.0.1", sshd["port"])
    ed = next(k for k in keys if k["key"].startswith("ssh-ed25519"))
    assert ed["key"] == sshd["host_key"] and ed["fingerprint"].startswith("SHA256:")
    priv = push.keypair(app.state.db)[0]
    rc, out = push.run_push("127.0.0.1", sshd["port"], "root", sshd["host_key"], "echo hallo; id -un", priv)
    assert rc == 0 and out.splitlines() == ["hallo", "root"]
    # falscher (nicht bestätigter) Server-Schlüssel -> Abbruch
    fake = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl"
    rc, out = push.run_push("127.0.0.1", sshd["port"], "root", fake, "echo nein", priv)
    assert rc != 0 and "nein" not in out
    with pytest.raises(push.PushError):
        push.run_push("127.0.0.1", sshd["port"], "root; rm", sshd["host_key"], "true", priv)


def test_start_push_ui_and_api(app, api, web, sshd, monkeypatch):
    db = app.state.db
    seen = {}

    def fake_cmd(url, token, ca_pem="", sudo=True, with_password=False):
        seen.update(url=url, token=token, sudo=sudo)
        return f"echo installiert-mit-{token}"
    monkeypatch.setattr(push, "install_command", fake_cmd)
    page = web.get("/clients/push").text
    assert "syschecker-push" in page                                       # öffentlicher Schlüssel steht da
    r = web.post("/clients/push/hostkey", data={"address": "127.0.0.1", "port": sshd["port"], "user": "root"})
    assert "SHA256:" in r.text and "Agent installieren" in r.text
    r = api.post("/api/v1/clients/push", json={"address": "127.0.0.1", "port": sshd["port"], "user": "root",
                                               "host_key": sshd["host_key"], "use_key": True})
    assert r.status_code == 200, r.text
    row = wait_done(db, r.json()["id"])
    assert row["status"] == "success" and "installiert-mit-ot_***" in row["output"]
    assert seen["token"] not in row["output"] and seen["sudo"] is False
    tok = db.one("SELECT label, role, uses_left FROM enroll_tokens ORDER BY id DESC LIMIT 1")
    assert tok == {"label": "SSH-Push 127.0.0.1", "role": "client", "uses_left": 1}
    assert api.get(f"/api/v1/clients/pushes/{row['id']}").json()["status"] == "success"
    assert db.one("SELECT detail FROM audit_log WHERE action = 'push.start'")["detail"].startswith(
        "root@127.0.0.1")
    # fremdes Gerät: gesperrt
    db.execute("INSERT INTO discovered_devices(mac, ip, hostname, first_seen, last_seen, status) "
               "VALUES('aa:bb:cc:dd:ee:ff', '127.0.0.1', 'fremd', 1, 1, 'foreign')")
    r = api.post("/api/v1/clients/push", json={"address": "127.0.0.1", "port": sshd["port"], "user": "root",
                                               "host_key": sshd["host_key"]})
    assert r.status_code == 400 and "fremd" in r.json()["detail"]
    assert api.post("/api/v1/clients/push", json={"address": "10.0.0.1", "user": "root", "host_key": "kaputt"}
                    ).status_code == 400
    assert api.post("/api/v1/clients/push/hostkey", json={"address": "127.0.0.1", "port": 1}).status_code == 400


def test_install_command():
    cmd = push.install_command("https://sc.firma.lan", "ot_abc", "-----BEGIN CERTIFICATE-----\nX\n-----END CERTIFICATE-----",
                               sudo=True, with_password=True)
    assert "install.sh?token=ot_abc" in cmd and '--cacert "$f.ca"' in cmd and 'sudo -S -p "" sh "$f"' in cmd
    assert 'sudo -n sh "$f"' in push.install_command("https://x", "t", sudo=True, with_password=False)
    r = subprocess.run(["sh", "-n", "-c", cmd], capture_output=True, text=True)
    assert r.returncode == 0, r.stderr
