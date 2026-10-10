"""Überwachung wichtiger Konfigurationsdateien: Agent meldet Prüfsummen (Inhalt nur bei Änderung, nie Geheimnisse),
Server bildet Diffs und meldet Änderungen."""

import hashlib
import time

from fastapi.testclient import TestClient

import syschecker_agent as agent
from conftest import enroll, make_report
from syschecker_server import filewatch, notify


def test_agent_reports_hashes_and_content_only_on_change(tmp_path):
    cfg = tmp_path / "app.conf"
    cfg.write_text("PermitRootLogin no\n")
    secret = tmp_path / "db-secret.conf"
    secret.write_text("password=geheim\n")
    binary = tmp_path / "bin.dat"
    binary.write_bytes(b"\x00\x01\x02")
    config = {"watch_files": f"{tmp_path}/*"}
    state = {"watch_files": []}                       # Serverliste leer -> nur die lokalen Muster
    files = {f["path"]: f for f in agent.get_files(config, state)}
    assert set(files) == {str(cfg), str(secret), str(binary)}
    assert files[str(cfg)]["content"] == "PermitRootLogin no\n"
    assert files[str(cfg)]["sha256"] == hashlib.sha256(b"PermitRootLogin no\n").hexdigest()
    assert "content" not in files[str(secret)] and files[str(secret)]["hash_only"]       # Geheimnis: nie Inhalt
    assert "content" not in files[str(binary)]
    agent._after_report({}, state, {"files": list(files.values())}, {"watch_files": ["/etc/hosts", 5]})
    assert state["watch_files"] == ["/etc/hosts"] and state["file_hashes"][str(cfg)] == files[str(cfg)]["sha256"]
    state["watch_files"] = []
    again = {f["path"]: f for f in agent.get_files(config, state)}
    assert "content" not in again[str(cfg)]                                               # unverändert: kein Inhalt
    cfg.write_text("PermitRootLogin yes\n")
    assert agent.get_files(config, state)[0]["content"] == "PermitRootLogin yes\n"
    # Muster vom Server nur unter /etc
    assert agent.watch_patterns({}, {"watch_files": ["/root/.ssh/id_rsa", "/etc/../root/x", "/etc/hosts"]}) == \
        ["/etc/hosts"]
    assert "/etc/sudoers" in agent.watch_patterns({}, {})                                 # Standardliste
    assert agent._hash_only("/etc/ssl/private/server.key") and agent._hash_only("/etc/shadow")
    assert not agent._hash_only("/etc/passwd")
    assert agent.get_files({"file_watch": "false"}, {}) is None


def entry(path, content, mode="0644", owner="root:root", hash_only=False, send=True):
    e = {"path": path, "sha256": hashlib.sha256(content.encode()).hexdigest(), "size": len(content), "mode": mode,
         "owner": owner, "mtime": int(time.time())}
    if hash_only:
        e["hash_only"] = True
    elif send:
        e["content"] = content
    return e


def test_server_diffs_and_notifies(app, client, web):
    db = app.state.db
    cfg = notify.load_config(db)
    cfg["slack"].update(enabled=True, webhook_url="https://example.invalid/hook")
    notify.save_config(db, cfg)
    creds = enroll(client, "web01")
    hid = creds["host_id"]
    a = TestClient(app)
    a.headers["Authorization"] = f"Bearer {creds['agent_token']}"
    sshd = "Port 22\nPermitRootLogin no\nPasswordAuthentication no\n"
    base = [entry("/etc/ssh/sshd_config", sshd), entry("/etc/shadow", "root:$6$x", "0640", "root:shadow", True),
            entry("/etc/sudoers.d/ops", "%ops ALL=(ALL) ALL\n")]

    def send(files):
        rep = make_report("web01")
        rep["files"] = files
        r = a.post("/api/v1/agent/report", json=rep)
        assert r.status_code == 200
        return r.json()
    resp = send(base)
    assert resp["watch_files"] is None                                   # Standardliste des Agents
    assert db.one("SELECT COUNT(*) AS n FROM host_files WHERE host_id = ?", (hid,))["n"] == 3
    assert not db.query("SELECT * FROM file_changes")                     # Ausgangsstand: keine Meldung
    # unverändert, Inhalt nicht mitgeschickt -> bleibt erhalten, keine Änderung
    send([entry("/etc/ssh/sshd_config", sshd, send=False), base[1], entry("/etc/sudoers.d/ops", "%ops ALL=(ALL) ALL\n",
                                                                          send=False)])
    assert not db.query("SELECT * FROM file_changes")
    assert db.one("SELECT content FROM host_files WHERE path = '/etc/ssh/sshd_config'")["content"] == sshd
    # Änderung + neue Datei + Rechte + Geheimnis geändert + Datei entfernt
    new_sshd = sshd.replace("PermitRootLogin no", "PermitRootLogin yes")
    send([entry("/etc/ssh/sshd_config", new_sshd), entry("/etc/shadow", "root:$6$y", "0640", "root:shadow", True),
          entry("/etc/sudoers.d/evil", "hacker ALL=(ALL) NOPASSWD: ALL\n", mode="0440")])
    ch = {c["path"]: c for c in db.query("SELECT * FROM file_changes")}
    assert ch["/etc/ssh/sshd_config"]["kind"] == "changed"
    assert "-PermitRootLogin no" in ch["/etc/ssh/sshd_config"]["diff"] and "+PermitRootLogin yes" in \
        ch["/etc/ssh/sshd_config"]["diff"]
    assert ch["/etc/shadow"]["kind"] == "changed" and "nur Prüfsumme" in ch["/etc/shadow"]["diff"]
    assert "$6$" not in ch["/etc/shadow"]["diff"]
    assert db.one("SELECT content FROM host_files WHERE path = '/etc/shadow'")["content"] is None
    assert ch["/etc/sudoers.d/evil"]["kind"] == "added" and "+hacker ALL" in ch["/etc/sudoers.d/evil"]["diff"]
    assert ch["/etc/sudoers.d/ops"]["kind"] == "removed"
    note = db.one("SELECT * FROM notifications WHERE kind = 'config_changed'")
    assert "web01: /etc/ssh/sshd_config (geändert)" in note["title"] and "+PermitRootLogin yes" in note["body"]
    # Rechte geändert, Ursache ein syschecker-Job
    jid = db.create_job(hid, "user_ensure", {"name": "ops"})
    db.execute("UPDATE jobs SET status = 'success', finished_at = ? WHERE id = ?", (int(time.time()), jid))
    send([entry("/etc/ssh/sshd_config", new_sshd, mode="0666", send=False),
          entry("/etc/shadow", "root:$6$y", "0640", "root:shadow", True),
          entry("/etc/sudoers.d/evil", "hacker ALL=(ALL) NOPASSWD: ALL\n", mode="0440", send=False)])
    c = db.one("SELECT * FROM file_changes WHERE kind = 'permissions'")
    assert "0644 → 0666" in c["diff"] and f"Job #{jid}" in c["cause"]
    # Anzeige
    page = web.get(f"/hosts/{hid}?tab=files").text
    assert "PermitRootLogin yes" in page and "nur Prüfsumme" in page and "Rechte/Besitzer" in page
    assert "/etc/sudoers.d/evil" in web.get("/files").text and "web01" in web.get("/files?q=sudoers").text
    # Wartungsmodus: keine Meldung, Änderung wird trotzdem festgehalten
    from syschecker_server import maintenance
    maintenance.start(db, hid, 60, "", "t")
    db.execute("DELETE FROM notifications")
    send([entry("/etc/ssh/sshd_config", sshd), entry("/etc/shadow", "root:$6$y", "0640", "root:shadow", True),
          entry("/etc/sudoers.d/evil", "x\n", mode="0440")])
    assert not db.query("SELECT * FROM notifications WHERE kind = 'config_changed'")
    assert db.one("SELECT COUNT(*) AS n FROM file_changes WHERE kind = 'changed'")["n"] >= 3
    # kaputte Einträge werden ignoriert
    assert filewatch.process(db, {"id": hid}, [{"path": "rel"}, "x", {"path": "/a", "sha256": "zz"}]) != []


def test_patterns_setting(app, client, web):
    db = app.state.db
    r = web.post("/files/patterns", data={"patterns": "/etc/ssh/sshd_config\n/root/.ssh/id_rsa"})
    assert "nur Pfade unter /etc/" in r.text
    web.post("/files/patterns", data={"patterns": "/etc/ssh/sshd_config\n/etc/nginx/*.conf"})
    assert filewatch.patterns(db) == ["/etc/ssh/sshd_config", "/etc/nginx/*.conf"]
    creds = enroll(client, "web01")
    a = TestClient(app)
    a.headers["Authorization"] = f"Bearer {creds['agent_token']}"
    assert a.post("/api/v1/agent/report", json=make_report("web01")).json()["watch_files"][1] == "/etc/nginx/*.conf"
    web.post("/files/patterns", data={"reset": "1"})
    assert filewatch.patterns(db) is None
