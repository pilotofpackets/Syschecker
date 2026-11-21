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


def test_bandwidth_limit_passed_to_tools(env, tmp_path):
    """BWLIMIT (KiB/s) aus der Ziel-Einstellung: rclone --bwlimit, restic --limit-upload, borg --upload-ratelimit
    (ältere Borg: --remote-ratelimit); ohne Grenze kein Schalter."""
    log = tmp_path / "args.log"
    bindir = tmp_path / "bin"
    real_rclone = (bindir / "rclone").read_text()
    (bindir / "rclone").write_text(real_rclone.replace("import json, os, shutil, sys\n", "import json, os, shutil, sys\n"
                                   f"open({str(log)!r}, 'a').write(' '.join(sys.argv[1:]) + '\\n')\n", 1))
    rc, out = env["run"]("backup-end", RCLONE_CONF + "BWLIMIT=6104\n")
    assert rc == 0 and "höchstens 50 Mbit/s" in out, out
    assert all("--bwlimit=6104K" in line for line in log.read_text().splitlines())
    log.unlink()
    rc, out = env["run"]("backup-end", RCLONE_CONF)
    assert rc == 0 and "--bwlimit" not in log.read_text() and "höchstens" not in out
    # Restic und Borg: Aufrufe mitschreiben
    for tool, help_text in (("restic", ""), ("borg", "--upload-ratelimit RATE")):
        (bindir / tool).write_text(f"#!/bin/bash\necho \"{tool} $*\" >> {log}\n"
                                   f"[ \"$1\" = create ] && [ \"$2\" = --help ] && echo '{help_text}'\nexit 0\n")
        (bindir / tool).chmod(0o755)
    env["run"]("backup-end", "MODE=restic\nREPO=s3:https://x/b\nKEEP=7\nPASSFILE=/dev/null\nBWLIMIT=512\n",
               storage="stage-restic")
    assert any(line.startswith("restic --limit-upload 512 backup") for line in log.read_text().splitlines()), \
        log.read_text()
    backup = tmp_path / "dump" / "vzdump-qemu-100-2026_11_11-01_00_00.vma.zst"
    backup.write_bytes(b"x" * 4096)               # Restic/Borg löschen die Datei nach dem Upload
    env["run"]("backup-end", "MODE=borg\nREPO=ssh://u@h:23/./b\nKEEP=7\nBWLIMIT=512\n", storage="stage-borg")
    assert any(line.startswith("borg create --upload-ratelimit 512 --stats") for line in log.read_text().splitlines())
    (bindir / "borg").write_text(f"#!/bin/bash\necho \"borg $*\" >> {log}\nexit 0\n")      # Borg 1.1
    backup.write_bytes(b"x" * 4096)
    env["run"]("backup-end", "MODE=borg\nREPO=ssh://u@h:23/./b\nKEEP=7\nBWLIMIT=512\n", storage="stage-borg")
    assert any(line.startswith("borg create --remote-ratelimit 512 --stats") for line in log.read_text().splitlines())


def test_space_reported_at_job_end(env, tmp_path):
    """Am Ende des Laufs meldet der Hook den Platz: belegt (rclone size / borg info / restic stats), gesamt und frei
    (rclone about) – unbekannte Werte als „-“."""
    bindir = tmp_path / "bin"
    real = (bindir / "rclone").read_text()
    (bindir / "rclone").write_text(real.replace('cmd = args[0]\n', 'cmd = args[0]\n'
        'if cmd == "size": print(\'{"count": 2, "bytes": 8192}\'); sys.exit(0)\n'
        'if cmd == "about": print(\'{"total": 1000000, "used": 400000, "free": 600000}\'); sys.exit(0)\n', 1))
    rc, out = env["run"]("job-end", RCLONE_CONF)
    assert "syschecker-space: used=8192 total=1000000 free=600000" in out, out
    from syschecker_server import targetspace
    assert targetspace.parse(out.splitlines()) == {"used": 8192, "total": 1000000, "free": 600000}
    # Restic mit SSH-Schlüssel: Platz per „rclone about“ über SFTP mit genau geprüften Teilen
    log = tmp_path / "about.log"
    (bindir / "rclone").write_text(real.replace('cmd = args[0]\n', 'cmd = args[0]\n'
        f'if cmd == "about": open({str(log)!r}, "w").write(args[1]); print(\'{{"total": 10, "free": 4}}\'); sys.exit(0)\n', 1))
    (bindir / "restic").write_text('#!/bin/bash\n[ "$1" = stats ] || [ "$3" = stats ] && echo \'{"total_size": 77}\'\n'
                                   'exit 0\n')
    (bindir / "restic").chmod(0o755)
    rc, out = env["run"]("job-end", "MODE=restic\nREPO=sftp://u1@u1.your-storagebox.de:23//home/restic\nKEEP=7\n"
                         "PASSFILE=/dev/null\nSSHKEY=/k\nKNOWN=/kh\n", storage="stage-restic")
    assert "syschecker-space: used=77 total=10 free=4" in out, out
    assert log.read_text() == ":sftp,host=u1.your-storagebox.de,user=u1,port=23,key_file=/k,known_hosts_file=/kh:/home/restic"
    rc, out = env["run"]("job-end", "MODE=restic\nREPO=s3:https://x/b\nKEEP=7\nPASSFILE=/dev/null\n", storage="stage-s3")
    assert "syschecker-space: used=77 total=- free=-" in out                     # S3: kein freier Platz
    assert targetspace.parse(out.splitlines()) == {"used": 77, "total": None, "free": None}


def test_restic_tags_vm_name_and_prunes_per_vm(env, tmp_path):
    """Restic-Stände tragen den VM-Namen (vzdump setzt HOSTNAME) als Tag; Aufräumen fasst alle Stände einer VM
    zusammen, auch ältere ohne Namen."""
    log = tmp_path / "restic.log"
    bindir = tmp_path / "bin"
    (bindir / "restic").write_text(f"#!/bin/bash\necho \"$*\" >> {log}\nexit 0\n")
    (bindir / "restic").chmod(0o755)
    rc, out = env["run"]("backup-end", "MODE=restic\nREPO=s3:https://x/b\nKEEP=7\nPASSFILE=/dev/null\n",
                         storage="stage-restic", HOSTNAME="lxws01; rm -rf /")
    calls = log.read_text().splitlines()
    backup = next(c for c in calls if c.startswith("backup"))
    assert "--tag syschecker --tag vmid-100 --tag name-lxws01rm-rf" in backup     # nur erlaubte Zeichen
    assert any(c.startswith("forget") and "--group-by  --keep-last 7" in c for c in calls), calls
