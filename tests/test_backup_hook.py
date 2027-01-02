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
    (bindir / "ssh").write_text("#!/bin/bash\nexit 255\n")         # nie ins Netz; einzelne Tests ersetzen es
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
    assert backuptargets.check_result(out.splitlines()) == (True, "1 Sicherung am Ziel vorhanden und lesbar")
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
        def emit(self, kind, title, body="", host=None, **kw):
            events.append((kind, title))
    backuptargets.record_check(db, t, True, "1 Sicherung am Ziel vorhanden und lesbar", N())
    backuptargets.record_check(db, t, False, "Ziel nicht lesbar: 403", N())
    backuptargets.record_check(db, t, False, "Ziel nicht lesbar: 403", N())             # nicht doppelt melden
    backuptargets.record_check(db, t, True, "1 Sicherung am Ziel vorhanden und lesbar", N())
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
    assert "syschecker-space: used=8192 total=1000000 free=600000 src=about" in out, out
    from syschecker_server import targetspace
    assert targetspace.parse(out.splitlines()) == {"used": 8192, "total": 1000000, "free": 600000, "source": "about"}
    # Restic über SFTP mit SSH-Schlüssel (kein Storage-Box-Host): Platz per „rclone about“ mit genau geprüften Teilen
    log = tmp_path / "about.log"
    (bindir / "rclone").write_text(real.replace('cmd = args[0]\n', 'cmd = args[0]\n'
        f'if cmd == "about": open({str(log)!r}, "w").write(args[1]); print(\'{{"total": 10, "free": 4}}\'); sys.exit(0)\n', 1))
    (bindir / "restic").write_text('#!/bin/bash\n[ "$1" = stats ] || [ "$3" = stats ] && echo \'{"total_size": 77}\'\n'
                                   'exit 0\n')
    (bindir / "restic").chmod(0o755)
    rc, out = env["run"]("job-end", "MODE=restic\nREPO=sftp://u1@nas.example.org:2222//srv/restic\nKEEP=7\n"
                         "PASSFILE=/dev/null\nSSHKEY=/k\nKNOWN=/kh\n", storage="stage-restic")
    assert "syschecker-space: used=77 total=10 free=4 src=about" in out, out
    assert log.read_text() == ":sftp,host=nas.example.org,user=u1,port=2222,key_file=/k,known_hosts_file=/kh:/srv/restic"
    log.unlink()
    # Hetzner Storage Box ohne SSH-Unterstützung: KEINE Größe – die SFTP-Abfrage kennt die gebuchte Größe nicht
    rc, out = env["run"]("job-end", "MODE=restic\nREPO=sftp://u1@u1.your-storagebox.de:23//home/restic\nKEEP=7\n"
                         "PASSFILE=/dev/null\nSSHKEY=/k\nKNOWN=/kh\n", storage="stage-restic")
    assert "syschecker-space: used=77 total=- free=- src=-" in out, out
    assert not log.exists()                                                       # rclone about gar nicht gefragt
    # Hetzner Storage Box mit SSH-Unterstützung: gebuchte Größe und frei per „df -m“ über SSH (Port 23), nicht statvfs
    (bindir / "ssh").write_text(f'#!/bin/bash\necho "$@" > {str(tmp_path / "ssh.log")!r}\n'
                                'echo "Filesystem     1M-blocks    Used Available Use% Mounted on"\n'
                                'echo "u1                 976563  312000    664563  32% /home"\n')
    rc, out = env["run"]("job-end", "MODE=restic\nREPO=sftp://u1@u1.your-storagebox.de:23//home/restic\nKEEP=7\n"
                         "PASSFILE=/dev/null\nSSHKEY=/k\nKNOWN=/kh\n", storage="stage-restic")
    assert f"syschecker-space: used=77 total={976563 * 1048576} free={664563 * 1048576} src=df" in out, out
    assert not log.exists()                                                       # rclone about nicht nötig
    ssh_args = (tmp_path / "ssh.log").read_text().split()
    assert ssh_args[-3:] == ["u1@u1.your-storagebox.de", "df", "-m"] and "-p" in ssh_args and "BatchMode=yes" in ssh_args
    rc, out = env["run"]("job-end", "MODE=restic\nREPO=s3:https://x/b\nKEEP=7\nPASSFILE=/dev/null\n", storage="stage-s3")
    assert "syschecker-space: used=77 total=- free=- src=-" in out                # S3: kein freier Platz
    assert targetspace.parse(out.splitlines()) == {"used": 77, "total": None, "free": None, "source": ""}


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
    # veraltete Sperren (abgebrochener Lauf) vor Sicherung und Aufräumen entfernen
    i_backup = next(i for i, c in enumerate(calls) if c.startswith("backup"))
    i_forget = next(i for i, c in enumerate(calls) if c.startswith("forget"))
    assert calls[i_backup - 1] == "unlock" and calls[i_forget - 1] == "unlock", calls


def _raw_env(tmp_path, avail_kb=50 * 1024 * 1024):
    """Hook mit RAW=1 auf eine unkomprimierte .vma-Datei – vma, df, restic und borg nachgebaut (protokollieren)."""
    bindir, etc, state = tmp_path / "rbin", tmp_path / "retc", tmp_path / "rstate"
    for d in (bindir, etc / "vzdump-upload.d", state):
        d.mkdir(parents=True)
    log = tmp_path / "calls.log"
    (bindir / "vma").write_text("#!/bin/bash\n[ \"$1\" = extract ] || exit 2\nmkdir \"$3\" || exit 3\n"
                                "echo 'scsi0: local:vm-100-disk-0' > \"$3/qemu-server.conf\"\n"
                                "head -c 8192 /dev/zero > \"$3/disk-drive-scsi0.raw\"\n")
    (bindir / "df").write_text(f"#!/bin/bash\necho 'Filesystem 1024-blocks Used Available Capacity Mounted'\n"
                               f"echo '/dev/x 1 1 {avail_kb} 1% /'\n")
    for tool in ("restic", "borg"):
        (bindir / tool).write_text(f"#!/bin/bash\necho \"{tool} $*\" >> {log}\n"
                                   f"for a in \"$@\"; do [ -d \"$a\" ] && ls \"$a\" >> {log}; done\nexit 0\n")
    for b in bindir.iterdir():
        b.chmod(0o755)
    hook = backuptargets.HOOK_SCRIPT.replace("/etc/syschecker", str(etc)).replace("/var/lib/syschecker", str(state))
    (tmp_path / "rhook.sh").write_text(hook)
    dump = tmp_path / "rdump"
    dump.mkdir()
    vma = dump / "vzdump-qemu-100-2026_11_11-01_00_00.vma"
    vma.write_bytes(b"v" * 4096)
    (dump / "vzdump-qemu-100-2026_11_01-01_00_00.raw").mkdir()          # Rest eines abgebrochenen Laufs

    def run(conf, storage="stage"):
        (etc / "vzdump-upload.d" / f"{storage}.conf").write_text(conf)
        e = dict(os.environ, PATH=f"{bindir}:{os.environ['PATH']}", STOREID=storage, TARGET=str(vma))
        r = subprocess.run(["bash", str(tmp_path / "rhook.sh"), "backup-end", "snapshot", "100"], env=e,
                           capture_output=True, text=True, timeout=60)
        return r.returncode, r.stdout + r.stderr, (log.read_text() if log.exists() else "")
    return run, dump


def test_raw_images_restic(tmp_path):
    """RAW=1: die Platten werden entpackt und als Rohabbilder gesichert (Tag raw, Größe der .vma), danach ist die
    Zwischenablage leer – auch Reste früherer Läufe sind weg."""
    run, dump = _raw_env(tmp_path)
    rc, out, calls = run("MODE=restic\nREPO=s3:https://x/b\nKEEP=7\nPASSFILE=/dev/null\nRAW=1\n")
    assert rc == 0, out
    backup = next(c for c in calls.splitlines() if c.startswith("restic") and " backup " in c)
    assert backup.endswith("/vzdump-qemu-100-2026_11_11-01_00_00.raw")
    assert "--tag raw --tag vmasize-4096" in backup
    assert "disk-drive-scsi0.raw" in calls and "qemu-server.conf" in calls
    assert "syschecker-upload: OK vzdump-qemu-100-2026_11_11-01_00_00.raw" in out and "Rohabbilder" in out
    assert list(dump.iterdir()) == []


def test_raw_images_borg_archive_name_and_comment(tmp_path):
    run, dump = _raw_env(tmp_path)
    rc, out, calls = run("MODE=borg\nREPO=ssh://u@h/./r\nKEEP=7\nRAW=1\n")
    assert rc == 0, out
    create = next(c for c in calls.splitlines() if c.startswith("borg create") and "::" in c)
    assert "::vzdump-qemu-100-2026_11_11-01_00_00.raw " in create
    assert "--comment syschecker-raw vma-size=4096" in create
    assert list(dump.iterdir()) == []


def test_raw_images_fall_back_without_space(tmp_path):
    """Zu wenig Platz in der Zwischenablage: wie bisher die .vma-Datei sichern, nichts entpacken."""
    run, dump = _raw_env(tmp_path, avail_kb=1024)
    rc, out, calls = run("MODE=restic\nREPO=s3:https://x/b\nKEEP=7\nPASSFILE=/dev/null\nRAW=1\n")
    assert rc == 0, out
    assert "zu wenig Platz in der Zwischenablage für Rohabbilder" in out
    backup = next(c for c in calls.splitlines() if c.startswith("restic") and " backup " in c)
    assert backup.endswith(".vma") and "--tag raw" not in backup
    assert list(dump.iterdir()) == []


def test_without_raw_vma_is_backed_up_as_before(tmp_path):
    run, dump = _raw_env(tmp_path)
    rc, out, calls = run("MODE=restic\nREPO=s3:https://x/b\nKEEP=7\nPASSFILE=/dev/null\n")
    backup = next(c for c in calls.splitlines() if c.startswith("restic") and " backup " in c)
    assert rc == 0 and backup.endswith(".vma") and "Rohabbilder" not in out


def test_raw_inventory_and_restore_commands():
    path = "/var/lib/vz/stage/dump/vzdump-qemu-100-2026_11_11-01_00_00.raw"
    snaps = [{"id": "abcdef0123", "time": "2026-11-11T01:00:00Z", "paths": [path],
              "tags": ["syschecker", "vmid-100", "raw", "vmasize-4096"], "summary": {"total_bytes_processed": 99999}}]
    import json
    lines = ["syschecker-list-begin restic", "syschecker-list: " + json.dumps(snaps), "syschecker-list-end"]
    item = backuptargets.parse_inventory(lines)[0]
    assert item["raw"] is True and item["size"] == 4096 and item["kind"] == "qemu" and item["vmid"] == 100
    t = {"type": "restic", "name": "Box", "cfg": {"via_storage": "stage", "restic_repo": "s3:https://x/b"}}
    cmds = backuptargets.restore_commands(t, item)
    assert "--sparse" in cmds and 'vma create "${D%.raw}.vma"' in cmds and f"D={path}" in cmds
    borg = backuptargets.parse_inventory(["syschecker-list-begin borg", "syschecker-list: " + json.dumps(
        {"archives": [{"name": "vzdump-qemu-100-2026_11_11-01_00_00.raw", "start": "2026-11-11T01:00:00"}]}),
        "syschecker-list-end"])[0]
    assert borg["raw"] is True and borg["vmid"] == 100
    t = {"type": "borg", "name": "B", "cfg": {"via_storage": "stage", "borg_host": "h", "borg_port": 22,
                                             "borg_user": "u", "borg_path": "r"}}
    cmds = backuptargets.restore_commands(t, borg)
    assert "borg extract --sparse" in cmds and "vma create" in cmds


def test_borg_stats_in_decimal_units():
    """Borg meldet MB/GB (dezimal) – auch das wird verständlich umgerechnet."""
    text = backuptargets.upload_stats(["syschecker-stats: neu übertragen 4.20 MB von 67.11 MB (nur Änderungen)"])
    assert text == "neu übertragen 4.0 MiB von 64.0 MiB – 94 % lagen schon am Ziel"


def test_restic_check_removes_stale_locks_first(env, tmp_path):
    """Eine liegen gebliebene Sperre (abgebrochener Lauf) blockiert sonst die Prüfung am Ziel: erst `restic unlock`
    (entfernt nur veraltete Sperren), dann `restic check`."""
    log = tmp_path / "restic-check.log"
    bindir = tmp_path / "bin"
    (bindir / "restic").write_text(f"#!/bin/bash\necho \"$*\" >> {log}\nexit 0\n")
    (bindir / "restic").chmod(0o755)
    rc, out = env["run"]("job-end", "MODE=restic\nREPO=s3:https://x/b\nKEEP=7\nCHECKDAYS=7\nPASSFILE=/dev/null\n",
                         storage="stage-unlock")
    calls = log.read_text().splitlines()
    i_check = next(i for i, c in enumerate(calls) if c.startswith("check"))
    assert calls[i_check - 1] == "unlock" and "syschecker-check: OK" in out, calls
    assert not any("--remove-all" in c for c in calls)                    # nie fremde, laufende Sperren


# -- Zwischenablage leeren und Platz vorher prüfen ----------------------------

def _files(tmp_path):
    return sorted(p.name for p in (tmp_path / "dump").iterdir())


NAME = "vzdump-qemu-100-2026_11_11-01_00_00"


def _side_files(tmp_path, notes="syschecker-Plan Nachts"):
    dump = tmp_path / "dump"
    (dump / f"{NAME}.log").write_text("log")
    (dump / f"{NAME}.vma.zst.notes").write_text(notes)
    other = dump / "vzdump-qemu-1001-2026_11_11-01_00_00.vma.zst"             # andere VM, ähnlicher Name
    other.write_bytes(b"y")
    return other.name


def test_staging_emptied_after_upload(env, tmp_path):
    other = _side_files(tmp_path)
    rc, out = env["run"]("backup-end", RCLONE_CONF)
    assert rc == 0 and _files(tmp_path) == [other], out


def test_staging_emptied_when_upload_fails(env, tmp_path):
    other = _side_files(tmp_path)
    rc, out = env["run"]("backup-end", RCLONE_CONF, FAKE_TRUNC="1")
    assert rc != 0 and "FEHLER" in out and _files(tmp_path) == [other], out


@pytest.mark.parametrize("mode", ["MODE=borg\nREPO=ssh://u@h/./r\nKEEP=7\n",
                                  "MODE=restic\nREPO=s3:https://x/b\nKEEP=7\nPASSFILE=/dev/null\n"])
def test_staging_emptied_when_borg_or_restic_fail(env, tmp_path, mode):
    other = _side_files(tmp_path)
    (tmp_path / "bin" / "restic").write_text("#!/bin/bash\necho 'Fatal: no space left' >&2\nexit 1\n")
    rc, out = env["run"]("backup-end", mode)
    assert rc != 0 and _files(tmp_path) == [other], out


def test_foreign_backup_and_local_target_stay(env, tmp_path):
    """Gescheiterter Upload einer fremden Sicherung: bleibt. KEEPLOCAL=1 (selbst ein Ziel): bleibt immer."""
    _side_files(tmp_path, notes="von Hand")
    before = _files(tmp_path)
    env["run"]("backup-end", RCLONE_CONF, FAKE_TRUNC="1")
    assert _files(tmp_path) == before
    rc, out = env["run"]("backup-end", RCLONE_CONF + "KEEPLOCAL=1\n")
    assert rc == 0 and _files(tmp_path) == before, out
    env["run"]("job-end", RCLONE_CONF + "KEEPLOCAL=1\n", DUMPDIR=str(tmp_path / "dump"))
    assert _files(tmp_path) == before


def test_safety_backup_is_removed_when_upload_fails(env, tmp_path):
    """„vor Neu-Aufsetzen“: scheitert der Upload, bricht der Vorgang ab – auch dann bleibt nichts liegen."""
    other = _side_files(tmp_path, notes="syschecker: vor Neu-Aufsetzen von x")
    env["run"]("backup-end", RCLONE_CONF, FAKE_TRUNC="1")
    assert _files(tmp_path) == [other]


def test_log_end_removes_log_of_deleted_backup(env, tmp_path):
    dump = tmp_path / "dump"
    other = _side_files(tmp_path)
    env["run"]("log-end", RCLONE_CONF)
    assert f"{NAME}.log" in _files(tmp_path)                                   # Sicherung noch da: Protokoll bleibt
    (dump / f"{NAME}.vma.zst").unlink()
    env["run"]("log-end", RCLONE_CONF)
    assert _files(tmp_path) == [other]


def test_job_end_sweeps_only_old_own_leftovers(env, tmp_path):
    dump = tmp_path / "dump"
    (dump / f"{NAME}.vma.zst").unlink()
    old = "vzdump-qemu-101-2026_10_01-01_00_00"
    for name, notes in ((old, "syschecker-Plan Nachts"), ("vzdump-qemu-102-2026_10_01-01_00_00", "geholt"),
                        ("vzdump-qemu-103-2026_10_01-01_00_00", "syschecker: vor Neu-Aufsetzen von x")):
        (dump / f"{name}.vma").write_text("x")
        (dump / f"{name}.vma.notes").write_text(notes)
    (dump / "vzdump-qemu-104-2026_10_01-01_00_00.vma.dat").write_text("halb")
    (dump / ".syschecker-fetch-99999.d").mkdir()
    (dump / ".syschecker-upload.abc").write_text("x")
    (dump / "vzdump-qemu-105-1970_01_01-00_00_00.vma").write_text("Test")
    n = len(_files(tmp_path))
    env["run"]("job-end", RCLONE_CONF, DUMPDIR=str(dump))
    assert len(_files(tmp_path)) == n                                          # alles jünger als ein Tag
    # ctime lässt sich nicht zurückdatieren: für den Test die Altersgrenze im Skript auf „sofort“ stellen
    hook = tmp_path / "hook.sh"
    text = hook.read_text()
    assert text.count("-cmin +1440") == 2
    hook.write_text(text.replace("-cmin +1440", "-cmin -1440"))
    env["run"]("job-end", RCLONE_CONF, DUMPDIR=str(dump))
    assert _files(tmp_path) == ["vzdump-qemu-102-2026_10_01-01_00_00.vma", "vzdump-qemu-102-2026_10_01-01_00_00.vma.notes",
                                "vzdump-qemu-103-2026_10_01-01_00_00.vma", "vzdump-qemu-103-2026_10_01-01_00_00.vma.notes",
                                "vzdump-qemu-105-1970_01_01-00_00_00.vma"]


SPACE_RESTIC = r'''#!/bin/bash
echo "$*" >> LOG
case "$*" in
  *prune*) echo 900000000000 > FREE ;;
  *snapshots*) echo '[{"summary":{"data_added_packed": 5000000000}}]' ;;
esac
'''
SPACE_CONF = "MODE=restic\nREPO=rclone:box:pve\nKEEP=7\nPASSFILE=/dev/null\n"


def _space(tmp_path, free, prune_helps=False):
    log, val = tmp_path / "r.log", tmp_path / "free"
    val.write_text(str(free))
    text = SPACE_RESTIC.replace("LOG", str(log)).replace("FREE", str(val) if prune_helps else "/dev/null")
    (tmp_path / "bin" / "restic").write_text(text)
    (tmp_path / "bin" / "rclone").write_text(
        f"#!/bin/bash\necho \"{{\\\"total\\\": 1000000000000, \\\"free\\\": $(cat {val})}}\"\n")
    return lambda: log.read_text() if log.exists() else ""


def test_backup_start_refuses_when_target_is_full(env, tmp_path):
    calls = _space(tmp_path, 9830400)
    rc, out = env["run"]("backup-start", SPACE_CONF)
    assert rc == 1 and "FEHLER Ziel voll: frei 9 MiB, gebraucht werden etwa 5.7 GiB – nicht gesichert" in out
    assert "prune" in calls()                                                 # erst aufräumen …
    n = calls().count("prune")
    env["run"]("backup-start", SPACE_CONF)
    assert calls().count("prune") == n                                        # … aber nicht bei jeder VM
    assert env["run"]("backup-start", SPACE_CONF + "KEEPLOCAL=1\n")[0] == 0   # bleibt ohnehin lokal: sichern


def test_backup_start_goes_on_after_cleanup_or_with_room(env, tmp_path):
    _space(tmp_path, 9830400, prune_helps=True)
    assert env["run"]("backup-start", SPACE_CONF)[0] == 0
    calls = _space(tmp_path, 700000000000)
    (tmp_path / "r.log").unlink()
    rc, out = env["run"]("backup-start", SPACE_CONF)
    assert rc == 0 and "FEHLER" not in out and "prune" not in calls()
    (tmp_path / "bin" / "rclone").write_text("#!/bin/bash\nexit 1\n")         # Ziel verrät nichts: sichern
    assert env["run"]("backup-start", SPACE_CONF)[0] == 0


@pytest.mark.parametrize("phase", ["backup-start", "backup-end", "job-end"])
@pytest.mark.parametrize("passphrase", [True, False])
def test_borg_with_passphrase_refuses_unencrypted_repository(env, tmp_path, phase, passphrase):
    """Mit Passphrase darf Borg kein unbekanntes, unverschlüsseltes Repository annehmen (am Ziel ausgetauscht)."""
    log = tmp_path / "borg-env.log"
    (tmp_path / "bin" / "borg").write_text(f"#!/bin/bash\necho \"$1 $BORG_UNKNOWN_UNENCRYPTED_REPO_ACCESS_IS_OK\" >> {log}\n")
    (tmp_path / "bin" / "ssh").write_text("#!/bin/bash\nprintf 'Filesystem 1M-blocks Used Available\\nx 1000000 1 999999\\n'\n")
    (tmp_path / "bin" / "ssh").chmod(0o755)
    conf = "MODE=borg\nREPO=ssh://u1@u1.your-storagebox.de:23/./b\nKEEP=7\nSSHKEY=/k\nKNOWN=/h\n"
    env["run"](phase, conf + ("PASSFILE=/p\n" if passphrase else ""), storage="stage-borg")
    calls = [line.split() for line in log.read_text().splitlines()]
    assert calls and {value for _, value in calls} == {"no" if passphrase else "yes"}


def test_borg_commands_to_copy_refuse_unencrypted_repository():
    cfg = {"via_storage": "stage", "borg_host": "h", "borg_port": 22, "borg_user": "u", "borg_path": "r", "keep": 7,
           "borg_key": "", "borg_known_host": "ssh-ed25519 AAAA", "encrypt_pass": "lange-passphrase"}
    t = {"id": 1, "type": "borg", "name": "B", "cfg": cfg}
    item = {"id": "vzdump-qemu-100-2026_11_11-01_00_00", "name": "vzdump-qemu-100-2026_11_11-01_00_00"}
    refuse = "BORG_UNKNOWN_UNENCRYPTED_REPO_ACCESS_IS_OK=no"
    script = backuptargets.install_script(t)
    assert refuse in script and """grep -q '"mode": *"none"'""" in script
    assert refuse in backuptargets.restore_commands(t, item)
    cfg["encrypt_pass"] = ""
    script = backuptargets.install_script(t)
    assert refuse not in script and '"none"' not in script
    assert refuse not in backuptargets.restore_commands(t, item)
