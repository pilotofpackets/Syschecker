"""Signierte Agent-Updates: Ed25519, Auslieferung, Selbstupdate im Agent, Knopf und Massenaktion."""

import base64
import os
import re
import shutil

import pytest
from fastapi.testclient import TestClient

import syschecker_agent as agent
from conftest import enroll, make_report
from syschecker_server import signing
from syschecker_server.config import Settings
from syschecker_server.main import create_app

RFC_SEED = bytes.fromhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
RFC_PUB = bytes.fromhex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
RFC_SIG = bytes.fromhex("e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e3970"
                        "1cf9b46bd25bf5f0595bbe24655141438e7a100b")


def test_ed25519_rfc8032_vector_and_agent_verify():
    assert signing.public_key(RFC_SEED) == RFC_PUB
    assert signing.sign(RFC_SEED, b"") == RFC_SIG
    for verify in (signing.verify, agent.ed25519_verify):
        assert verify(RFC_PUB, b"", RFC_SIG)
        assert not verify(RFC_PUB, b"x", RFC_SIG)
        assert not verify(RFC_PUB, b"", RFC_SIG[:63] + bytes([RFC_SIG[63] ^ 1]))
        assert not verify(b"\0" * 32, b"", RFC_SIG)
        assert not verify(RFC_PUB, b"", b"kurz")
    for _ in range(5):
        seed, msg = os.urandom(32), os.urandom(200)
        assert agent.ed25519_verify(signing.public_key(seed), msg, signing.sign(seed, msg))


def test_ed25519_matches_cryptography_if_available():
    ed = pytest.importorskip("cryptography.hazmat.primitives.asymmetric.ed25519")
    from cryptography.hazmat.primitives import serialization as ser
    for _ in range(5):
        seed, msg = os.urandom(32), os.urandom(100)
        key = ed.Ed25519PrivateKey.from_private_bytes(seed)
        pub = key.public_key().public_bytes(ser.Encoding.Raw, ser.PublicFormat.Raw)
        assert signing.public_key(seed) == pub and signing.sign(seed, msg) == key.sign(msg)


def test_server_signs_agent_and_pins_key_in_installers(client, app, tmp_path):
    rel = signing.agent_release(app.state.settings)
    assert rel["mode"] == "server" and rel["version"] == agent.AGENT_VERSION and rel["sig"]
    assert (tmp_path / "agent-signing.key").stat().st_mode & 0o777 == 0o600
    code = client.get("/agent/syschecker_agent.py").content
    sig = base64.b64decode(client.get("/agent/syschecker_agent.py.sig").text)
    assert agent.ed25519_verify(base64.b64decode(rel["pubkey"]), code, sig)
    sh = client.get("/install.sh?token=enroll-123").text
    assert f"set_conf update_pubkey {rel['pubkey']}" in sh
    late = client.get("/provision/enroll-123/late.sh?profile=ubuntu-24.04&mac=usb").text
    assert f"update_pubkey = {rel['pubkey']}" in late


def offline_app(tmp_path):
    agent_dir = tmp_path / "agent"
    agent_dir.mkdir()
    src = os.path.join(os.path.dirname(agent.__file__), "syschecker_agent.py")
    shutil.copy(src, agent_dir / "syschecker_agent.py")
    seed = os.urandom(32)
    settings = Settings(db_path=str(tmp_path / "o.db"), admin_password="secret", enroll_token="enroll-123",
                        agent_dir=str(agent_dir), agent_pubkey=signing.b64(signing.public_key(seed)),
                        background_tasks=False, require_https=False, secure_cookies=False)
    return TestClient(create_app(settings)), seed, agent_dir


def test_offline_key_mode(tmp_path):
    c, seed, agent_dir = offline_app(tmp_path)
    assert c.get("/agent/syschecker_agent.py.sig").status_code == 404        # noch nicht signiert
    assert not (tmp_path / "agent-signing.key").exists()                    # Server hat keinen Schlüssel
    # mit dem richtigen Offline-Schlüssel signieren (wie "syschecker-server sign-agent")
    keyfile = tmp_path / "offline.key"
    keyfile.write_text(signing.b64(seed))
    assert signing.cli_sign(str(keyfile), str(agent_dir / "syschecker_agent.py")) == 0
    sig = c.get("/agent/syschecker_agent.py.sig")
    assert sig.status_code == 200
    # falscher Schlüssel -> Server liefert die Signatur nicht aus
    other = tmp_path / "other.key"
    signing.cli_keygen(str(other))
    signing.cli_sign(str(other), str(agent_dir / "syschecker_agent.py"))
    assert c.get("/agent/syschecker_agent.py.sig").status_code == 404


def make_fetch(files: dict):
    def fetch(path):
        return files[path]
    return fetch


def bump(code: bytes, version: str) -> bytes:
    return re.sub(rb'^AGENT_VERSION = "[^"]+"', b'AGENT_VERSION = "' + version.encode() + b'"', code, count=1,
                  flags=re.M)


def test_self_update_checks_signature_and_version(tmp_path):
    seed = os.urandom(32)
    pub = signing.b64(signing.public_key(seed))
    target = tmp_path / "syschecker-agent"
    target.write_text("# alte Version\n")
    src = open(os.path.join(os.path.dirname(agent.__file__), "syschecker_agent.py"), "rb").read()
    newer = bump(src, "99.0.0")
    files = {"/agent/syschecker_agent.py": newer,
             "/agent/syschecker_agent.py.sig": signing.b64(signing.sign(seed, newer)).encode()}
    cfg = {"update_pubkey": pub}

    with pytest.raises(RuntimeError, match="update_pubkey"):
        agent.self_update({}, {}, {}, target=str(target), fetch=make_fetch(files))
    # manipulierte Datei
    bad = dict(files, **{"/agent/syschecker_agent.py": newer + b"\nimport os; os.system('id')\n"})
    with pytest.raises(RuntimeError, match="Signatur ungültig"):
        agent.self_update(cfg, {}, {}, target=str(target), fetch=make_fetch(bad))
    # anderer Schlüssel
    with pytest.raises(RuntimeError, match="Signatur ungültig"):
        agent.self_update({"update_pubkey": signing.b64(signing.public_key(os.urandom(32)))}, {}, {},
                          target=str(target), fetch=make_fetch(files))
    assert target.read_text() == "# alte Version\n"
    # Downgrade wird abgelehnt (auch korrekt signiert)
    older = bump(src, "0.0.1")
    old_files = {"/agent/syschecker_agent.py": older,
                 "/agent/syschecker_agent.py.sig": signing.b64(signing.sign(seed, older)).encode()}
    with pytest.raises(RuntimeError, match="kein Downgrade"):
        agent.self_update(cfg, {}, {}, target=str(target), fetch=make_fetch(old_files))
    # gleiche Version: nichts zu tun
    same = {"/agent/syschecker_agent.py": src, "/agent/syschecker_agent.py.sig": signing.b64(signing.sign(seed, src)).encode()}
    rc, out, _, reloaded = agent.self_update(cfg, {}, {}, target=str(target), fetch=make_fetch(same))
    assert rc == 0 and not reloaded and "bereits aktuell" in out
    # gültig -> ersetzt, Backup bleibt
    rc, out, _, reloaded = agent.self_update(cfg, {}, {}, target=str(target), fetch=make_fetch(files))
    assert rc == 0 and reloaded and "99.0.0" in out
    assert target.read_bytes() == newer and (tmp_path / "syschecker-agent.bak").read_text() == "# alte Version\n"
    assert os.stat(target).st_mode & 0o777 == 0o755


def test_self_update_via_job_and_server(app, client, tmp_path):
    """Kompletter Weg: Server signiert, Agent holt Datei+Signatur über die echte API und prüft sie."""
    rel = signing.agent_release(app.state.settings)
    target = tmp_path / "agent.py"
    target.write_text("# alt\n")
    cfg = {"update_pubkey": rel["pubkey"]}
    fetch = lambda path: client.get(path).content  # noqa: E731
    rc, out, _, reloaded = agent.self_update(cfg, {}, {"force": True}, target=str(target), fetch=fetch)
    assert rc == 0 and reloaded and target.read_bytes() == client.get("/agent/syschecker_agent.py").content
    # Job-Weg: ohne Schlüssel sauberer Fehler statt Absturz
    status, rc, output, after = agent.execute_job({"type": "agent_update", "params": {}}, None, {}, {})
    assert status == "failed" and "update_pubkey" in output and after is None
    # allowed_jobs kann das Selbstupdate abschalten
    status, _, output, _ = agent.execute_job({"type": "agent_update", "params": {}}, None,
                                             {"allowed_jobs": "refresh,upgrade"}, {})
    assert status == "failed" and "allowed_jobs" in output


def test_host_page_button_and_bulk(app, client, web):
    rel = signing.agent_release(app.state.settings)
    hosts = {}
    for name, version, key in (("neu", rel["version"], signing.key_fingerprint(rel["pubkey"])),
                               ("alt", "0.5.9", signing.key_fingerprint(rel["pubkey"])),
                               ("uralt", "0.5.0", "")):
        creds = enroll(client, name)
        a = TestClient(app)
        a.headers["Authorization"] = f"Bearer {creds['agent_token']}"
        rep = make_report(name)
        rep["agent_version"], rep["agent_update_key"] = version, key
        a.post("/api/v1/agent/report", json=rep)
        hosts[name] = creds["host_id"]
    assert "Agent aktualisieren" in web.get(f"/hosts/{hosts['alt']}").text
    assert "einmal per install.sh neu installieren" in web.get(f"/hosts/{hosts['uralt']}").text
    assert "Agent aktualisieren" not in web.get(f"/hosts/{hosts['neu']}").text
    prov = web.get("/provisioning").text
    assert "Agent-Updates" in prov and "Alle aktualisieren" in prov
    web.post("/bulk", data={"target": "agent_outdated", "type": "agent_update"})
    jobs = {h: [j["type"] for j in app.state.db.list_jobs(hid, 10)] for h, hid in hosts.items()}
    assert jobs == {"neu": [], "alt": ["agent_update"], "uralt": []}
