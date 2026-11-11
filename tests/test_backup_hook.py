"""Das vzdump-Hook-Skript wirklich ausführen (bash) – mit nachgebautem rclone, borg und restic:
Upload samt Größenprüfung, gründliche Prüfung am Ziel (höchstens alle CHECKDAYS Tage), Fehler im Protokoll."""

import os
import shutil
import subprocess
import sys
import textwrap

import pytest

from syschecker_server import backuptargets

FAKE_RCLONE = r'''#!PYTHON
import json, os, shutil, sys
root = os.environ["FAKE_REMOTE"]
args, i = [], 1
while i < len(sys.argv):
    a = sys.argv[i]
    if a in ("--config", "--retries", "--low-level-retries", "--include"):
        i += 2; continue
    if a.startswith("--"):
        i += 1; continue
    args.append(a); i += 1
def local(p):
    return os.path.join(root, p.split(":", 1)[1].lstrip("/"))
cmd = args[0]
if cmd == "copyto":
    os.makedirs(os.path.dirname(local(args[2])), exist_ok=True)
    shutil.copyfile(args[1], local(args[2]))
    if os.environ.get("FAKE_TRUNC"):
        with open(local(args[2]), "r+b") as f:
            f.truncate(3)
elif cmd == "lsjson":
    p = local(args[1])
    files = [p] if os.path.isfile(p) else [os.path.join(p, n) for n in sorted(os.listdir(p))] if os.path.isdir(p) else []
    if not files and not os.path.isdir(p):
        sys.exit(3)
    print(json.dumps([{"Name": os.path.basename(f), "Size": os.path.getsize(f)} for f in files]))
elif cmd == "lsf":
    p = local(args[1])
    print("\n".join(sorted(os.listdir(p))) if os.path.isdir(p) else "")
elif cmd == "deletefile":
    os.remove(local(args[1]))
'''


@pytest.fixture
def env(tmp_path):
    if not shutil.which("bash"):
        pytest.skip("bash fehlt")
    bindir = tmp_path / "bin"
    bindir.mkdir()
    (bindir / "rclone").write_text(FAKE_RCLONE.replace("PYTHON", sys.executable))
    (bindir / "borg").write_text("#!/bin/bash\necho \"Archive consistency check failed: segment 7 corrupt\" >&2\nexit 1\n")
    (bindir / "restic").write_text("#!/bin/bash\nexit 0\n")
    for b in bindir.iterdir():
        b.chmod(0o755)
    etc, state, remote = tmp_path / "etc", tmp_path / "state", tmp_path / "remote"
    (etc / "vzdump-upload.d").mkdir(parents=True)
    remote.mkdir()
    hook = backuptargets.HOOK_SCRIPT.replace("/etc/syschecker", str(etc)).replace("/var/lib/syschecker", str(state))
    (tmp_path / "hook.sh").write_text(hook)
    dump = tmp_path / "dump"
    dump.mkdir()
    backup = dump / "vzdump-qemu-100-2026_11_11-01_00_00.vma.zst"
    backup.write_bytes(b"x" * 4096)

    def run(phase, conf, storage="offsite", **extra):
        (etc / "vzdump-upload.d" / f"{storage}.conf").write_text(textwrap.dedent(conf))
        e = dict(os.environ, PATH=f"{bindir}:{os.environ['PATH']}", FAKE_REMOTE=str(remote), STOREID=storage,
                 TARGET=str(backup), **extra)
        r = subprocess.run(["bash", str(tmp_path / "hook.sh"), phase, "snapshot", "100"], env=e,
                           capture_output=True, text=True, timeout=60)
        return r.returncode, r.stdout + r.stderr
    return {"run": run, "remote": remote, "state": state}


RCLONE_CONF = "REMOTE=syschecker1:bucket/pve\nKEEP=7\nCHECKDAYS=7\n"


def test_upload_checks_size(env):
    rc, out = env["run"]("backup-end", RCLONE_CONF)
    assert rc == 0 and "syschecker-upload: OK vzdump-qemu-100-2026_11_11-01_00_00.vma.zst" in out, out
    assert (env["remote"] / "bucket/pve/vzdump-qemu-100-2026_11_11-01_00_00.vma.zst").stat().st_size == 4096
    rc, out = env["run"]("backup-end", RCLONE_CONF, FAKE_TRUNC="1")      # Ziel hat nur einen Teil gespeichert
    assert rc == 1 and "syschecker-upload: FEHLER Datei am Ziel unvollständig (3 von 4096 Bytes)" in out, out
    assert backuptargets.check_upload(out.splitlines()).startswith("Datei am Ziel unvollständig")


def test_periodic_check_at_target(env):
    rc, out = env["run"]("job-end", RCLONE_CONF)
    assert "syschecker-check: FEHLER Ziel nicht lesbar" in out                     # noch nichts hochgeladen
    env["run"]("backup-end", RCLONE_CONF)
    rc, out = env["run"]("job-end", RCLONE_CONF)
    assert rc == 0 and "syschecker-check: OK 1 Sicherung(en) am Ziel vorhanden und lesbar" in out, out
    assert backuptargets.check_result(out.splitlines()) == (True, "1 Sicherung(en) am Ziel vorhanden und lesbar")
    rc, out = env["run"]("job-end", RCLONE_CONF)
    assert "syschecker-check" not in out                                           # erst nach CHECKDAYS wieder
    # Borg: Prüfung schlägt fehl -> Fehlertext im Protokoll, kein „geprüft“-Vermerk (nächster Lauf prüft erneut)
    rc, out = env["run"]("job-end", "MODE=borg\nREPO=ssh://u@h:23/./b\nKEEP=7\nCHECKDAYS=7\n", storage="stage-borg")
    ok, msg = backuptargets.check_result(out.splitlines())
    assert rc == 0 and not ok and "segment 7 corrupt" in msg
    assert not (env["state"] / "check-stage-borg").exists()
    rc, out = env["run"]("job-end", "MODE=restic\nREPO=s3:https://x/b\nKEEP=7\nCHECKDAYS=7\nPASSFILE=/dev/null\n",
                         storage="stage-restic")
    assert "syschecker-check: OK Restic-Repository geprüft" in out


def test_check_recorded_and_shown(app, web):
    db = app.state.db
    web.post("/vm-backup-targets", data={"name": "Wasabi", "type": "s3", "via_storage": "offsite", "keep": "7",
                                         "check_days": "3", "s3_bucket": "firma", "s3_prefix": "pve/",
                                         "s3_access_key": "AK", "s3_secret_key": "SK", "encrypt": "off"})
    t = backuptargets.by_name(db, "Wasabi")
    assert t["cfg"]["check_days"] == 3 and "CHECKDAYS=3" in backuptargets.install_script(t)
    events = []

    class N:
        def emit(self, kind, title, body="", host=None):
            events.append((kind, title))
    backuptargets.record_check(db, t, True, "1 Sicherung(en) am Ziel vorhanden und lesbar", N())
    backuptargets.record_check(db, t, False, "Ziel nicht lesbar: 403", N())
    backuptargets.record_check(db, t, False, "Ziel nicht lesbar: 403", N())             # nicht doppelt melden
    backuptargets.record_check(db, t, True, "1 Sicherung(en) am Ziel vorhanden und lesbar", N())
    assert [k for k, _ in events] == ["backup_failed", "backup_check_ok"]
    backuptargets.record_check(db, t, False, "Ziel nicht lesbar: 403")
    last = backuptargets.last_check(db, t["id"])
    assert not last["ok"] and last["message"] == "Ziel nicht lesbar: 403"
