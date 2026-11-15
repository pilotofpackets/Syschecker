"""Signierte Releases: SSH-signierte Tags (Updater prüft vor dem Installieren) und signierte Prüfsummen; SBOM."""

import json
import os
import shutil
import subprocess

import pytest

from test_selfupdate import ROOT, updater

pytestmark = pytest.mark.skipif(not shutil.which("ssh-keygen") or not shutil.which("git"), reason="ssh-keygen/git fehlt")


def sh(*cmd, cwd=None, inp=None):
    r = subprocess.run(cmd, cwd=cwd, input=inp, capture_output=True, text=True)
    assert r.returncode == 0, (cmd, r.stdout, r.stderr)
    return r.stdout


def keypair(tmp_path, name):
    key = tmp_path / name
    sh("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", name, "-f", str(key))
    return key


def signers_file(tmp_path, *keys):
    path = tmp_path / "allowed_signers"
    path.write_text("".join(f'release@syschecker namespaces="git,syschecker-release" {k.with_suffix(".pub").read_text()}'
                            for k in keys))
    return path


@pytest.fixture
def repo(tmp_path):
    r = tmp_path / "repo"
    r.mkdir()
    sh("git", "init", "-q", cwd=r)
    sh("git", "config", "user.email", "release@example.org", cwd=r)
    sh("git", "config", "user.name", "Release", cwd=r)
    (r / "CHANGELOG.md").write_text("# Changelog\n## [0.14.0] – 2026-12-01\n- neu\n## [0.15.0]\n- noch neuer\n")
    sh("git", "add", ".", cwd=r)
    sh("git", "commit", "-q", "-m", "eins", cwd=r)
    return r


def make_updater(repo, signers, srv):
    conf = {"REPO_DIR": str(repo), "URL": "https://sc.lan", "TOKEN": "upd_x", "MODE": "compose"}
    if signers:
        conf["ALLOWED_SIGNERS"] = str(signers)
    up = updater.Updater(conf, sleep=lambda s: None)
    up.api = srv
    up.deploy = lambda: (0, "gebaut")
    up.wait_for = lambda version: True
    return up


class Server:
    def __init__(self, update=None):
        self.update, self.reports = update, []

    def __call__(self, method, path, body=None, timeout=30):
        if path.endswith("/poll"):
            return {"current": "0.13.0", "update": self.update}
        if path.endswith("/backup"):
            return {"name": "vorher.tar.gz"}
        self.reports.append(body)
        return {}


def test_updater_installs_only_signed_tags(tmp_path, repo):
    good, evil = keypair(tmp_path, "release"), keypair(tmp_path, "angreifer")
    signers = signers_file(tmp_path, good)
    sh("git", "-c", "gpg.format=ssh", "-c", "gpg.ssh.program=ssh-keygen", "-c", f"user.signingkey={good}", "tag", "-s", "v0.14.0", "-m", "0.14.0", cwd=repo)
    (repo / "x").write_text("x")
    sh("git", "add", ".", cwd=repo)
    sh("git", "commit", "-q", "-m", "zwei", cwd=repo)
    sh("git", "-c", "gpg.format=ssh", "-c", "gpg.ssh.program=ssh-keygen", "-c", f"user.signingkey={evil}", "tag", "-s", "v0.15.0", "-m", "0.15.0", cwd=repo)
    sh("git", "tag", "-a", "v0.16.0", "-m", "unsigniert", cwd=repo)

    srv = Server()
    up = make_updater(repo, signers, srv)
    up.git = lambda *a: up.run(["git"] + list(a))          # ohne runuser (Test läuft als Besitzer)
    up.tick()
    rep = srv.reports[0]
    assert [a["version"] for a in rep["available"]] == ["0.14.0"] and rep["available"][0]["signed"] is True
    assert rep["signatures"] is True and "0.16.0" in rep["message"] and "0.15.0" in rep["message"]

    srv.update = "0.15.0"                                   # falscher Schlüssel: abgelehnt, nichts ausgecheckt
    head = sh("git", "rev-parse", "HEAD", cwd=repo)
    up.tick()
    assert srv.reports[-1]["state"] == "failed" and "nicht mit einem erlaubten Schlüssel" in srv.reports[-1]["message"]
    assert sh("git", "rev-parse", "HEAD", cwd=repo) == head

    srv.update = "0.14.0"                                   # richtig signiert: genau dieser Commit
    up.tick()
    assert srv.reports[-1]["state"] == "ok"
    assert sh("git", "rev-parse", "HEAD", cwd=repo) == sh("git", "rev-parse", "v0.14.0^{commit}", cwd=repo)


def test_without_signers_everything_is_offered(repo):
    sh("git", "tag", "-a", "v0.14.0", "-m", "x", cwd=repo)
    srv = Server()
    up = make_updater(repo, None, srv)
    up.git = lambda *a: up.run(["git"] + list(a))
    up.tick()
    assert srv.reports[0]["available"][0]["signed"] is None and srv.reports[0]["signatures"] is False


def test_verify_release_script(tmp_path):
    key = keypair(tmp_path, "release")
    signers = signers_file(tmp_path, key)
    dist = tmp_path / "dist"
    dist.mkdir()
    (dist / "syschecker-0.14.0.tar.gz").write_bytes(b"archiv")
    (dist / "syschecker-0.14.0.cdx.json").write_text("{}")
    (dist / "SHA256SUMS").write_text(sh("sha256sum", "syschecker-0.14.0.tar.gz", "syschecker-0.14.0.cdx.json", cwd=dist))
    sh("ssh-keygen", "-Y", "sign", "-f", str(key), "-n", "syschecker-release", str(dist / "SHA256SUMS"))
    script = str(ROOT / "tools" / "verify-release.sh")
    ok = subprocess.run(["sh", script, str(dist), str(signers)], capture_output=True, text=True)
    assert ok.returncode == 0 and "Signatur gültig" in ok.stdout
    (dist / "syschecker-0.14.0.tar.gz").write_bytes(b"manipuliert")
    bad = subprocess.run(["sh", script, str(dist), str(signers)], capture_output=True, text=True)
    assert bad.returncode != 0 and "Prüfsummen" in bad.stderr
    other = signers_file(tmp_path, keypair(tmp_path, "fremd"))
    assert subprocess.run(["sh", script, str(dist), str(other)], capture_output=True).returncode != 0


def test_release_script_signs_and_writes_sbom():
    text = (ROOT / "tools" / "release.sh").read_text()
    assert "--sign-key" in text and "tag -s" in text and "ssh-keygen -Y sign" in text and ".cdx.json" in text


def test_sbom(app, web, api):
    from syschecker_server import __version__, sbom
    doc = sbom.build(app.state.settings.agent_dir, include_os=False)
    assert doc["bomFormat"] == "CycloneDX" and doc["specVersion"] == "1.5"
    assert doc["metadata"]["component"]["version"] == __version__
    names = {c["name"]: c for c in doc["components"]}
    assert names["fastapi"]["purl"].startswith("pkg:pypi/fastapi@")
    agent = names["syschecker-agent-linux"]
    assert agent["version"] and len(agent["hashes"][0]["content"]) == 64
    assert {"syschecker-agent-windows", "syschecker-agent-macos"} <= set(names)
    fake = lambda cmd, **kw: subprocess.CompletedProcess(cmd, 0, "openssl\t3.0.15-1\tamd64\n", "")  # noqa: E731
    debs = sbom.os_components(runner=fake)
    assert debs[0]["purl"].startswith("pkg:deb/") and debs[0]["purl"].endswith("?arch=amd64")
    r = api.get("/api/v1/system/sbom")
    assert r.status_code == 200 and r.json()["bomFormat"] == "CycloneDX"
    dl = web.get("/about/sbom.json")
    assert dl.status_code == 200 and "attachment" in dl.headers["content-disposition"]
    assert "SBOM herunterladen" in web.get("/about").text
    out = subprocess.run(["python3", "-m", "syschecker_server.sbom", "--no-os"], cwd=ROOT / "server",
                         capture_output=True, text=True, env=dict(os.environ, PYTHONPATH=str(ROOT / "server")))
    assert json.loads(out.stdout)["bomFormat"] == "CycloneDX"
