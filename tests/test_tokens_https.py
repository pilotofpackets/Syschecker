import re

import pytest
from fastapi.testclient import TestClient

from syschecker_server.config import Settings
from syschecker_server.main import create_app


def enroll(client, token, name="web01"):
    return client.post("/api/v1/agent/enroll", json={"enroll_token": token, "machine_id": name + "-mid",
                                                     "hostname": name})


def test_rotation_keeps_existing_hosts(app, client, web):
    old = app.state.db.get_setting("enroll_token")
    app.state.db.set_setting("enroll_token_from_env", "")   # wie ohne SYSCHECKER_ENROLL_TOKEN
    creds = enroll(client, old).json()
    r = web.post("/provisioning/tokens/rotate", follow_redirects=False)
    assert "msg=" in r.headers["location"]
    new = app.state.db.get_setting("enroll_token")
    assert new != old
    assert enroll(client, old, "web02").status_code == 403          # altes Token gilt nicht mehr
    assert enroll(client, new, "web02").status_code == 200
    host = TestClient(app)
    host.headers["Authorization"] = f"Bearer {creds['agent_token']}"
    assert host.get("/api/v1/agent/jobs").status_code == 200       # bestehender Host läuft weiter
    assert client.get(f"/provision/{old}/cloud-init/ubuntu-24.04").status_code == 403


def test_env_token_cannot_be_rotated_in_ui(web):
    r = web.post("/provisioning/tokens/rotate", follow_redirects=False)   # conftest setzt enroll_token per Settings
    assert "err=" in r.headers["location"]


def test_one_time_tokens(app, client, web):
    r = web.post("/provisioning/tokens", data={"label": "db02", "profile": "ubuntu-24.04", "uses": "1",
                                               "hours": "1"})
    token = re.search(r"(ot_[A-Za-z0-9_-]+)", r.text).group(1)
    assert "install.sh?token=" + token in r.text
    assert client.get(f"/install.sh?token={token}").status_code == 200   # Laden verbraucht nicht
    resp = enroll(client, token, "db02")
    assert resp.status_code == 200
    host = app.state.db.get_host(resp.json()["host_id"])
    assert host["profile"] == "ubuntu-24.04"                           # Profil aus dem Token
    assert enroll(client, token, "db03").status_code == 403            # verbraucht
    assert client.get(f"/install.sh?token={token}").status_code == 403
    assert "db02" in web.get("/provisioning").text


def test_one_time_token_expiry_and_revoke(app, client, web):
    from syschecker_server import enrollment
    db = app.state.db
    t1 = enrollment.create(db, "x", None, 5, 1, "admin")
    db.execute("UPDATE enroll_tokens SET expires_at = 1")
    assert enroll(client, t1).status_code == 403
    t2 = enrollment.create(db, "y", None, 5, 1, "admin")
    tid = db.one("SELECT id FROM enroll_tokens ORDER BY id DESC LIMIT 1")["id"]
    web.post(f"/provisioning/tokens/{tid}/revoke")
    assert enroll(client, t2).status_code == 403


def test_global_enroll_can_be_disabled(app, client, web):
    web.post("/provisioning/tokens/global", data={})
    assert enroll(client, "enroll-123").status_code == 403
    # abgeschaltet heißt auch: keine Installer-Daten (Passwort-Hash!) mehr mit dem globalen Token
    assert client.get("/provision/enroll-123/cloud-init/ubuntu-24.04").status_code == 403
    web.post("/provisioning/tokens/global", data={"enabled": "1"})
    assert enroll(client, "enroll-123").status_code == 200


@pytest.fixture
def https_app(tmp_path):
    ca = tmp_path / "ca.pem"
    ca.write_text("-----BEGIN CERTIFICATE-----\nTUlJQmZha2U=\n-----END CERTIFICATE-----\n")
    return create_app(Settings(db_path=str(tmp_path / "h.db"), public_url="https://checker.test",
                               provisioning_url="http://10.0.0.10:8000", admin_password="secret",
                               enroll_token="enroll-123", api_token="api-456", boot_dir=str(tmp_path / "boot"),
                               background_tasks=False, require_https=True, ca_file=str(ca)))


def test_https_enforced(https_app):
    http = TestClient(https_app, base_url="http://checker.test")
    https = TestClient(https_app, base_url="https://checker.test")
    r = http.get("/login", follow_redirects=False)
    assert r.status_code == 307 and r.headers["location"] == "https://checker.test/login"
    assert http.post("/api/v1/agent/enroll", json={"enroll_token": "enroll-123", "machine_id": "m",
                                                   "hostname": "h"}).status_code == 403
    assert http.get("/api/v1/hosts", headers={"Authorization": "Bearer api-456"}).status_code == 403
    assert http.get("/install.sh?token=enroll-123", follow_redirects=False).status_code == 307
    # Boot/Installer-Konfiguration darf über die Provisionierungs-URL per HTTP kommen
    assert http.get("/provision/enroll-123/ipxe?mac=52:54:00:00:00:01", follow_redirects=False).status_code == 200
    assert http.get("/ca.crt", follow_redirects=False).status_code == 200
    r = https.get("/login")
    assert r.status_code == 200 and "max-age" in r.headers["strict-transport-security"]
    assert https.post("/api/v1/agent/enroll", json={"enroll_token": "enroll-123", "machine_id": "m",
                                                    "hostname": "h"}).status_code == 200


def test_https_generated_scripts(https_app):
    http = TestClient(https_app, base_url="http://checker.test")
    https = TestClient(https_app, base_url="https://checker.test")
    ipxe = http.get("/provision/enroll-123/ipxe/ubuntu-24.04?mac=52:54:00:00:00:01").text
    assert "http://10.0.0.10:8000/boot/" in ipxe and "s=http://10.0.0.10:8000/provision/" in ipxe
    late = http.get("/provision/enroll-123/late.sh?profile=ubuntu-24.04&mac=auto").text
    assert "PUBLIC=https://checker.test" in late and "SERVER=http://10.0.0.10:8000" in late
    assert "BEGIN CERTIFICATE" in late and "allow_http = false" in late and "ca_file" in late
    sh = https.get("/install.sh?token=enroll-123").text
    assert "SERVER=https://checker.test" in sh and "BEGIN CERTIFICATE" in sh and "--cacert" in sh
    import yaml
    ci = yaml.safe_load(https.get("/provision/enroll-123/cloud-init/ubuntu-24.04").text)
    assert "BEGIN CERTIFICATE" in ci["ca_certs"]["trusted"][0]
