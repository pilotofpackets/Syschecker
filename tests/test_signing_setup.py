"""Release-Signaturen über die Oberfläche einrichten: Schlüssel hinterlegen, Updater übernimmt ihn, Release signieren."""

import re
import subprocess

import pytest
from fastapi.testclient import TestClient

from syschecker_server import selfupdate
from test_release_signing import Server, keypair, make_updater, pytestmark, repo, sh  # noqa: F401
from test_selfupdate import ROOT, newer, updater

KEY = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI" + "A" * 43
ENTER = 'data-open="dlg-signers"'


@pytest.fixture
def host(tmp_path, monkeypatch):
    conf = tmp_path / "updater.conf"
    conf.write_text("# Kopf\nURL=https://sc.lan\nTOKEN=upd_x\nALLOWED_SIGNERS=\n")
    monkeypatch.setattr(updater, "CONF", str(conf))
    monkeypatch.setattr(updater, "SIGNERS_FILE", str(tmp_path / "signers"))
    return conf


def pub(key):
    return key.with_suffix(".pub").read_text()


def test_parse_signers(tmp_path):
    key = keypair(tmp_path, "release")
    line = pub(key)
    want = " ".join(line.split()[:2])
    assert selfupdate.parse_signers(f"# Kommentar\n\n{line}\nrelease@x namespaces=\"git\" {line}") == [want]
    assert selfupdate.fingerprint(want) == sh("ssh-keygen", "-lf", str(key)).split()[1]
    for bad, text in ((key.read_text(), "private"), ("", "einfügen"), ("ssh-ed25519 AAAA", "gültiger"),
                      ("ssh-ed25519", "gültiger"), ("hallo welt", "gültiger"),
                      (want.replace("ssh-ed25519 ", "ssh-rsa "), "gültiger")):
        with pytest.raises(ValueError, match=text):
            selfupdate.parse_signers(bad)


def test_setup_in_ui(app, web, api, tmp_path):
    token = re.search(r"--token (upd_[\w-]+)", web.post("/settings/update/token").text).group(1)
    u = TestClient(app)
    u.headers["Authorization"] = f"Bearer {token}"
    u.post("/api/v1/updater/status", json={"available": [], "mode": "compose", "signatures": False,
                                           "repo": "https://github.com/firma/syschecker.git"})
    page = web.get("/settings/update").text
    assert "nicht geprüft" in page and ENTER in page and "ssh-keygen -t ed25519" in page and ".md" not in page
    # falsche Eingabe: Meldung, Eingabe bleibt, Dialog geht wieder auf
    bad = web.post("/settings/update/signers", data={"keys": "quatsch <b>"}).text
    assert "Kein gültiger öffentlicher SSH-Schlüssel" in bad and "quatsch &lt;b&gt;" in bad and "showModal" in bad
    assert "signers" not in u.get("/api/v1/updater/poll").json()
    private = web.post("/settings/update/signers", data={"keys": keypair(tmp_path, "k").read_text()}).text
    assert "Das ist der private Schlüssel" in private and "BEGIN OPENSSH" not in private

    key = " ".join(pub(tmp_path / "k").split()[:2])
    r = web.post("/settings/update/signers", data={"keys": pub(tmp_path / "k")}, follow_redirects=False)
    assert r.status_code == 303 and u.get("/api/v1/updater/poll").json()["signers"] == [key]
    assert "wird eingeschaltet" in web.get("/settings/update").text
    st = lambda: api.get("/api/v1/system/update").json()  # noqa: E731
    fp = selfupdate.fingerprint(key)
    assert st()["signature_state"] == "pending" and st()["signer_keys"] == [fp]

    u.post("/api/v1/updater/status", json={"available": [], "signatures": False, "signature_problem": "Git ist zu alt"})
    assert st()["signature_state"] == "problem" and "Git ist zu alt" in web.get("/settings/update").text
    v = newer()
    u.post("/api/v1/updater/status", json={"available": [], "signatures": True, "signer_fps": [fp, "<b>"],
                                           "unsigned": [v, "0.0.1", "x"], "repo": "https://github.com/firma/syschecker.git"})
    assert st()["signature_state"] == "active" and st()["unsigned"] == [v]
    page = web.get("/settings/update").text
    assert fp in page and f"{v}: veröffentlicht, aber nicht mit deinem Release-Schlüssel signiert" in page
    assert "git clone -q git@github.com:firma/syschecker.git" in page              # beide Wege: SSH-Schlüssel und Token
    assert "git clone -q https://github.com/firma/syschecker.git" in page and f'sign-release.sh&#34; {v}' in page.replace(
        'sign-release.sh" ', "sign-release.sh&#34; ")
    # anderer Schlüssel im Server: der Host bleibt bei seinem, die Seite sagt es
    keypair(tmp_path, "k2")
    assert api.put("/api/v1/system/update/signers", json={"keys": pub(tmp_path / "k2")}).json()["signature_state"] == "mismatch"
    assert "anderer Schlüssel" in web.get("/settings/update").text
    assert api.put("/api/v1/system/update/signers", json={"keys": "x"}).status_code == 400
    # Adresse aus der Meldung landet in einem Befehl: nur unverdächtige
    for url in ("https://x/$(id)", "http://x/y", "https://a@b/c", "https://x/y;id", 5):
        u.post("/api/v1/updater/status", json={"available": [], "signatures": True, "repo": url})
        assert st()["repo"] == ""


def test_updater_adopts_key_once(tmp_path, repo, host):  # noqa: F811
    good, evil = keypair(tmp_path, "release"), keypair(tmp_path, "angreifer")
    sign = lambda key, tag: sh("git", "-c", "gpg.format=ssh", "-c", "gpg.ssh.program=ssh-keygen", "-c",  # noqa: E731
                               f"user.signingkey={key}", "tag", "-s", tag, "-m", tag, cwd=repo)
    sign(good, "v0.14.0")
    sign(evil, "v0.15.0")
    # altes, gültig signiertes Release unter neuer Nummer
    sh("git", "update-ref", "refs/tags/v0.16.0", sh("git", "rev-parse", "v0.14.0", cwd=repo).strip(), cwd=repo)
    sh("git", "remote", "add", "origin", "git@github.com:firma/syschecker.git", cwd=repo)
    srv = Server()
    keys = [" ".join(pub(good).split()[:2])]
    up = make_updater(repo, None, lambda m, p, body=None, timeout=30: {**srv(m, p, body), "signers": keys}
                      if p.endswith("/poll") else srv(m, p, body))
    up.git = lambda *a: up.run(["git"] + list(a))
    up.tick()
    rep = srv.reports[-1]
    assert rep["signatures"] is True and [a["version"] for a in rep["available"]] == ["0.14.0"]
    assert set(rep["unsigned"]) == {"0.15.0", "0.16.0"} and rep["signer_fps"] == [selfupdate.fingerprint(keys[0])]
    assert rep["repo"] == "https://github.com/firma/syschecker.git" and rep["signature_problem"] == ""
    text = host.read_text()
    assert text.count("ALLOWED_SIGNERS=") == 1 and f"ALLOWED_SIGNERS={tmp_path}/signers" in text
    assert "TOKEN=upd_x" in text and text.startswith("# Kopf") and host.stat().st_mode & 0o777 == 0o600
    # der Server schickt später einen anderen Schlüssel: bleibt ohne Wirkung
    keys[:] = [" ".join(pub(evil).split()[:2])]
    up.tick()
    assert [a["version"] for a in srv.reports[-1]["available"]] == ["0.14.0"]


def test_updater_reports_old_git(repo, host):  # noqa: F811
    up = make_updater(repo, None, Server())
    up.git = lambda *a: (0, "git version 2.30.2")
    assert "2.34" in up.adopt_signers([KEY]) and "ALLOWED_SIGNERS=\n" in host.read_text()
    up.git = lambda *a: (0, "git version 2.39.5 (Apple Git-154)")
    assert up.adopt_signers(["ssh-ed25519 AAAA\nboese", 5]) == "" and not up.signers


def test_repo_url(repo):  # noqa: F811
    up = make_updater(repo, None, Server())
    for url, want in (("git@github.com:a/b.git", "https://github.com/a/b.git"),
                      ("ssh://git@ssh.github.com:443/a/b.git", "https://github.com/a/b.git"),
                      ("https://user:geheim@github.com/a/b.git", "https://github.com/a/b.git"), ("/srv/repo", "")):
        up.git = lambda *a, url=url: (0, url + "\n")
        assert up.repo_url() == want


@pytest.fixture
def clone(tmp_path):
    """Origin (bare) mit einem Release auf main und ein frischer Klon mit dem Skript."""
    origin, work = tmp_path / "origin.git", tmp_path / "work"
    sh("git", "init", "-q", "--bare", "-b", "main", str(origin))
    sh("git", "clone", "-q", str(origin), str(work))
    sh("git", "checkout", "-q", "-B", "main", cwd=work)
    (work / "tools").mkdir()
    (work / "tools" / "sign-release.sh").write_text((ROOT / "tools" / "sign-release.sh").read_text())
    (work / "pyproject.toml").write_text('[project]\nversion = "0.14.2"\n')
    (work / "CHANGELOG.md").write_text("# Changelog\n\n## [0.14.2] – 2026-12-22\n\n### Neu\n- Signaturen\n\n## [0.14.1]\n- alt\n")
    sh("git", "add", ".", cwd=work)
    sh("git", "-c", "user.name=a", "-c", "user.email=a@example.org", "commit", "-q", "-m", "Release", cwd=work)
    sh("git", "push", "-q", "origin", "main", cwd=work)
    return origin, work


def run(work, *args, inp=""):
    return subprocess.run(["sh", str(work / "tools" / "sign-release.sh"), *args], input=inp, capture_output=True, text=True)


@pytest.mark.parametrize("existing", [False, True])
def test_sign_release(tmp_path, clone, existing):
    origin, work = clone
    key = keypair(tmp_path, "release")
    if existing:                              # Tag über die GitHub-Seite angelegt: ohne Signatur, main ist schon weiter
        sh("git", "tag", "v0.14.2", "main", cwd=origin)
        (work / "neu").write_text("x")
        sh("git", "add", ".", cwd=work)
        sh("git", "-c", "user.name=a", "-c", "user.email=a@example.org", "commit", "-q", "-m", "danach", cwd=work)
        sh("git", "push", "-q", "origin", "main", cwd=work)
    released = sh("git", "rev-parse", "main~1" if existing else "main", cwd=origin).strip()
    no = run(work, "--key", str(key), inp="n\n")
    assert no.returncode == 1 and "nichts geändert" in no.stdout
    assert existing or not sh("git", "tag", cwd=origin)
    r = run(work, "--key", str(key), inp="j\n")
    assert r.returncode == 0, r.stderr
    assert "v0.14.2" in r.stdout and sh("ssh-keygen", "-lf", str(key)).split()[1] in r.stdout
    assert sh("git", "rev-parse", "v0.14.2^{commit}", cwd=origin).strip() == released
    body = sh("git", "for-each-ref", "--format=%(contents)", "refs/tags/v0.14.2", cwd=origin)
    assert "### Neu\n- Signaturen" in body and "- alt" not in body and "BEGIN SSH SIGNATURE" in body
    again = run(work, "--key", str(key))
    assert again.returncode == 0 and "schon mit diesem Schlüssel signiert" in again.stdout


def test_sign_release_errors(tmp_path, clone):
    _, work = clone
    assert "Schlüssel" in run(work, "--key", str(tmp_path / "fehlt")).stderr
    key = str(keypair(tmp_path, "release"))
    assert "nicht 0.15.0" in run(work, "0.15.0", "--key", key, "--yes").stderr
    assert "Version wie" in run(work, "abc", "--key", key).stderr
