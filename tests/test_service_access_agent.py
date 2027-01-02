"""Agent: Dienstzugang – ein Konto, das per SSH genau einen Befehl ausführen darf."""

import base64
import fcntl
import hashlib
import json
import os
import shutil
import socket
import subprocess
import time

import pytest

import syschecker_agent as agent


def key(n=1, comment="dienst@intranet", kind="ssh-ed25519"):
    blob = len(kind).to_bytes(4, "big") + kind.encode() + (32).to_bytes(4, "big") + bytes([n]) * 32
    return f"{kind} {base64.b64encode(blob).decode()} {comment}".strip()


PATH = "/usr/local/sbin/hole-zertifikate"
SCRIPT = "#!/bin/sh\necho \"erlaubt: $1\"\n"
SHA = hashlib.sha256(SCRIPT.encode()).hexdigest()
SPEC = {"name": "zertdienst", "comment": "Beispiel: Zertifikate", "ssh_keys": [key()], "from": [], "path": PATH,
        "sudo": True, "pass_original_command": True}
ALLOW = {}                                      # Standard: Skripte dürfen installiert werden
DENY = {"allow_service_scripts": "false"}


class Box:
    """Kleines System in einem Verzeichnis; useradd, visudo, sudo -l und sshd -T sind nachgebaut."""

    def __init__(self, root):
        self.root, self.calls = root, []
        self.visudo, self.sshd, self.extra_rules, self.sudoers_read = 0, "", [], True
        for d in ("etc/sudoers.d", "etc/skel", "home", "usr/local/sbin", "usr/local/bin", "usr/bin", "var/lib/syschecker"):
            (root / d).mkdir(parents=True)
        (root / "etc/passwd").write_text("root:x:0:0::/root:/bin/bash\nops:x:1000:1000::/home/ops:/bin/bash\n"
                                         "www-data:x:33:33::/var/www:/usr/sbin/nologin\n")
        (root / "etc/group").write_text("root:x:0:\nsudo:x:27:ops\nwww-data:x:33:\n")
        (root / "etc/shadow").write_text("root:*:1::::::\nops:!:1::::::\n")
        (root / "etc/skel/.profile").write_text("# leer\n")

    def script(self, text=SCRIPT, mode=0o755, path=PATH):
        p = self.root / path.lstrip("/")
        p.write_text(text)
        p.chmod(mode)
        return p

    def lines(self, name, drop=None, add=None):
        f = self.root / "etc" / name
        text = "".join(l for l in f.read_text().splitlines(True) if l.split(":")[0] != drop)
        f.write_text(text + (add or ""))

    def run(self, cmd, timeout=600, env=None, check=False):
        self.calls.append(cmd)
        if cmd[0] == "useradd":
            o = dict(zip(cmd[1:], cmd[2:]))
            self.lines("passwd", add=f"{cmd[-1]}:x:990:990:{o['--comment']}:{o['--home-dir']}:{o['--shell']}\n")
            self.lines("group", add=f"{cmd[-1]}:x:990:\n")
            self.lines("shadow", add=f"{cmd[-1]}:{o['--password']}:1::::::\n")
            shutil.copytree(self.root / "etc/skel", self.root / o["--home-dir"].lstrip("/"))
        elif cmd[0] == "userdel":
            home = agent._passwd_entry(str(self.root), cmd[-1])[5]
            for f in ("passwd", "group", "shadow"):
                self.lines(f, drop=cmd[-1])
            if "-r" in cmd:
                shutil.rmtree(self.root / home.lstrip("/"))
        elif cmd[0] == "usermod":
            o, e = dict(zip(cmd[1:], cmd[2:])), agent._passwd_entry(str(self.root), cmd[-1])
            self.lines("passwd", cmd[-1], ":".join(e[:4] + [o["--comment"], e[5], o["--shell"]]) + "\n")
            self.lines("shadow", cmd[-1], f"{cmd[-1]}:*:1::::::\n")
            g = (self.root / "etc/group").read_text().replace(f":27:ops,{cmd[-1]}", ":27:ops")
            (self.root / "etc/group").write_text(g)
        elif cmd[0] == "visudo":
            return self.visudo, "", "syntax error" if self.visudo else ""
        elif cmd[0] == "sudo":
            f, rules = self.root / "etc/sudoers.d" / (agent.ACCESS_SUDO_PREFIX + cmd[-1]), list(self.extra_rules)
            if f.exists() and self.sudoers_read:
                rules.append(f.read_text().splitlines()[1].split("ALL=", 1)[1])
            return 0, (f"User {cmd[-1]} may run the following commands on h:\n" + "".join(f"    {r}\n" for r in rules)
                       if rules else f"User {cmd[-1]} is not allowed to run sudo on h.\n"), ""
        elif cmd[0].endswith("sshd"):
            return 0, self.sshd or ("pubkeyauthentication yes\nforcecommand none\nauthorizedkeyscommand none\n"
                                    "authorizedkeysfile .ssh/authorized_keys .ssh/authorized_keys2\n"), ""
        return 0, "", ""

    def job(self, action="apply", spec=None, config=None, **params):
        rc, out, err = agent.service_access_job(dict(params, action=action, spec=dict(SPEC, **(spec or {}))),
                                                config or {}, str(self.root), self.run)
        line = next((l for l in out.splitlines() if l.startswith(agent.ACCESS_HEAD)), None)
        return rc, out + err, json.loads(line[len(agent.ACCESS_HEAD):]) if line else None

    def remove(self, **params):
        rc, out, err = agent.service_access_job(dict({"action": "remove", "name": "zertdienst"}, **params), {},
                                                str(self.root), self.run)
        return rc, out + err

    @property
    def keys(self):
        return self.root / "home/zertdienst/.ssh/authorized_keys"

    @property
    def sudo(self):
        return self.root / "etc/sudoers.d/95-syschecker-dienst-zertdienst"

    def snapshot(self):
        return {str(p.relative_to(self.root)): (p.read_bytes(), p.stat().st_mode, p.stat().st_mtime_ns)
                for p in self.root.rglob("*") if p.is_file()}

    def problems(self):
        return [p["code"] for a in agent.get_service_access(str(self.root)) for p in a["problems"]]


@pytest.fixture
def box(tmp_path):
    return Box(tmp_path)


def test_create_twice_change_and_remove(box):
    box.script()
    rc, text, res = box.job()
    assert rc == 0 and res["ok"], text
    line = ('restrict,command="sudo /usr/local/sbin/hole-zertifikate \\"$SSH_ORIGINAL_COMMAND\\"" ' + key())
    assert box.keys.read_text().split("\n") == [agent.KEYS_BEGIN, line, agent.KEYS_END, ""]
    assert box.keys.stat().st_mode & 0o777 == 0o600
    assert box.sudo.read_text().splitlines()[1] == "zertdienst ALL=(root) NOPASSWD: /usr/local/sbin/hole-zertifikate"
    assert box.sudo.stat().st_mode & 0o777 == 0o440
    add = next(c for c in box.calls if c[0] == "useradd")
    assert add[add.index("--password") + 1] == "*" and add[add.index("--shell") + 1] == "/bin/sh" and "--system" in add
    assert add[add.index("--comment") + 1] == "Beispiel - Zertifikate"          # „:“ trennt in /etc/passwd die Felder
    # noch einmal: keine Datei ändert sich
    before = box.snapshot()
    rc, text, _ = box.job()
    assert rc == 0 and "nichts geändert" in text and box.snapshot() == before
    # ändern: ohne sudo, ohne Anfrage, zweiter Schlüssel, Absender
    rc, text, _ = box.job(spec={"sudo": False, "pass_original_command": False, "ssh_keys": [key(), key(2)],
                                "from": ["192.0.2.10/32", "2001:DB8::/32", "192.0.2.10"]})
    assert rc == 0 and not box.sudo.exists(), text
    assert box.keys.read_text().split("\n")[1] == \
        'restrict,from="192.0.2.10,2001:db8::/32",command="/usr/local/sbin/hole-zertifikate" ' + key()
    # mit sudo, aber ohne Anfrage: "" verbietet jedes Argument
    box.job(spec={"pass_original_command": False})
    assert box.sudo.read_text().splitlines()[1].endswith('hole-zertifikate ""')
    rc, text = box.remove()
    assert rc == 0 and not box.sudo.exists() and not (box.root / "home/zertdienst").exists()
    assert agent._passwd_entry(str(box.root), "zertdienst") is None and agent.load_access(str(box.root)) == {}
    assert (box.root / PATH.lstrip("/")).exists()                                   # Skript bleibt
    assert box.remove()[0] == 0                                                     # zweimal entfernen schadet nicht


BAD = [{"name": n} for n in ("root", "Root", "a b", "a\n", "-x", "a" * 33, "a,b", "a:b", "../a", "", None, 7, "%sudo", "ALL")] + \
    [{"path": p} for p in ("/usr/bin/id", "/usr/local/sbin/a b", "/usr/local/sbin/../x", "/usr/local/sbin/..", "x",
                           "/usr/local/sbin/a/b", "/usr/local/sbin/a\n", '/usr/local/sbin/a"', "/usr/local/sbin/a,b",
                           "/usr/local/sbin/a*", "/usr/local/sbin/a\\", "/usr/local/sbin/", "/usr/local/sbin/a..b",
                           "/usr/local/sbin/$(id)", "/usr/local/bin/syschecker-agent", None)] + \
    [{"comment": c} for c in ("a\nb", "a\rb", "a\x0bb", "a\u2028b", "a\x85b", "a\x00b", "x" * 101, "a\u202eb")] + \
    [{"ssh_keys": k} for k in ([], None, "x", [key()] * 11, [7], ['command="id" ' + key()], ["no-pty " + key()],
                               [key() + "\nssh-rsa AAAA"], [key(comment="a\u2028" + key(3))],
                               [key(comment="a\x85b")], ["ssh-rsa " + key().split()[1]], ["ssh-ed25519 AAAA"],
                               ["ssh-dss " + "A" * 40], ["cert-authority " + key()], ["#" + key()])] + \
    [{"from": f} for f in (['192.0.2.1"'], ["192.0.2.1,*"], ["*"], ["!192.0.2.1"], ["host.example"], ["192.0.2.5/24"],
                           ["0.0.0.0/0"], ["::/0"], ['fe80::1%a",x="'], ["192.0.2.1\n"], "192.0.2.1", [1], ["192.0.2.1"] * 21)] + \
    [{"sudo": "ja"}, {"pass_original_command": 1}, {"options": "x"}, {"sha256": "x"}, {"sha256": "A" * 64},
     {"script": SCRIPT}, {"script": SCRIPT, "sha256": "0" * 64}, {"script": "echo", "sha256": "0" * 64},
     {"script": "#!/bin/sh\r\n", "sha256": hashlib.sha256(b"#!/bin/sh\r\n").hexdigest()},
     {"script": "#!/bin/sh\n" + "#" * 65536, "sha256": hashlib.sha256(b"#!/bin/sh\n" + b"#" * 65536).hexdigest()}]


@pytest.mark.parametrize("bad", BAD, ids=lambda b: ascii(b)[:60])
def test_escape_attempts_are_refused(box, bad):
    box.script()
    before = box.snapshot()
    with pytest.raises(ValueError):
        box.job(spec=bad)
    assert box.snapshot() == before


def test_same_key_without_restriction(box):
    """sshd nimmt die erste passende Zeile – auch aus authorized_keys2 und mit anderem Kommentar."""
    box.script()
    box.job()
    managed = box.keys.read_text()
    plain = key(comment="ohne Einschraenkung")
    for before, after, second in ((plain + "\n", "", ""), ("", plain + "\n", ""), ("", "", plain + "\n"),
                                  ('no-pty,environment="A=ssh-rsa b" ' + plain + "\n", "", "")):
        box.keys.write_text(before + managed + after)
        if second:
            (box.keys.parent / "authorized_keys2").write_text(second)
        assert "key_open" in box.problems()
        rc, text, res = box.job("check")
        assert rc == 0 and res["remove_keys"][0]["same"] and res["confirm"], text
        rc, text, _ = box.job()                              # ohne Vorschau wird nichts Fremdes entfernt
        assert rc == 4 and "Bestätigung" in text and plain in box.keys.read_text() + second
        rc, text, _ = box.job(expect=res["expect"])
        assert rc == 0 and box.keys.read_text() == managed and not (box.keys.parent / "authorized_keys2").exists()
        assert box.problems() == []
    box.keys.write_text(managed + key(9) + "\n")             # fremder anderer Schlüssel: auch weg
    assert box.problems() == ["key_foreign"]
    assert box.job(expect=box.job("check")[2]["expect"])[0] == 0 and box.keys.read_text() == managed
    # Kommentar mit Zeilentrenner: bleibt für sshd eine Zeile, darf nie zu zweien werden
    box.keys.write_text("# a\u2028" + plain + "\n" + managed)
    assert box.problems() == []


def test_same_key_for_another_account_is_reported(box):
    box.script()
    box.job()
    other = box.root / "home/ops/.ssh"
    other.mkdir(parents=True)
    (other / "authorized_keys").write_text(key(comment="ops") + "\n")
    assert box.problems() == ["key_open"]
    assert "ops" in agent.get_service_access(str(box.root))[0]["problems"][0]["text"]
    assert (other / "authorized_keys").read_text() == key(comment="ops") + "\n"


def test_preview_is_bound_to_the_state(box):
    box.script()
    before = box.snapshot()
    rc, text, res = box.job("check")
    assert rc == 0 and box.snapshot() == before and res["changes"] and not any(c[0] == "useradd" for c in box.calls)
    assert res["sudo_rule"] == "zertdienst ALL=(root) NOPASSWD: " + PATH and "restrict,command=" in res["key_lines"][0]
    box.script(SCRIPT + "# neu\n")
    rc, text, _ = box.job(expect=res["expect"])
    assert rc == 4 and "seit der Vorschau geändert" in text and not box.sudo.exists()
    rc, _, _ = box.job(spec={"comment": "anders"}, expect=box.job("check")[2]["expect"])
    assert rc == 4                                            # Vorschau gilt nur für dieselben Angaben


def test_bad_sudoers_keeps_the_old_state(box):
    box.script()
    box.job()
    sudo, keys = box.sudo.read_bytes(), box.keys.read_bytes()
    box.visudo = 1
    rc, text, _ = box.job(spec={"pass_original_command": False})
    assert rc == 1 and "alter Stand" in text and box.sudo.read_bytes() == sudo and box.keys.read_bytes() == keys
    assert os.listdir(box.root / "etc/sudoers.d") == [box.sudo.name]                # keine Reste
    box.visudo = 0
    box.remove()
    box.visudo = 1
    rc, text, _ = box.job()
    assert rc == 1 and agent._passwd_entry(str(box.root), "zertdienst") is None and not box.sudo.exists()
    assert not (box.root / "home/zertdienst").exists()


def test_effective_sudo_rights_are_checked(box):
    box.script()
    box.extra_rules = ["(ALL) NOPASSWD: ALL"]
    rc, text, _ = box.job()
    assert rc == 1 and "mehr als diesen Befehl" in text and agent._passwd_entry(str(box.root), "zertdienst") is None
    rc, text, _ = box.job(spec={"sudo": False})
    assert rc == 1 and "mehr als diesen Befehl" in text
    box.extra_rules = ["(ALL) ALL"]                          # openSUSE: braucht ein Passwort, das Konto hat keines
    rc, text, _ = box.job()
    assert rc == 0 and "ein Passwort verlangen" in text
    box.remove()
    box.extra_rules, box.sudoers_read = [], False            # /etc/sudoers.d wird nicht gelesen
    rc, text, _ = box.job()
    assert rc == 1 and "wirkt nicht" in text and not box.sudo.exists()


def test_script_must_belong_to_root_alone(box, monkeypatch):
    assert box.job()[0] == 3 and "fehlt" in box.job()[1]
    rc, text, res = box.job(wait=True)                       # Bauplan: kein Fehler, aber auch kein Zugang
    assert rc == 0 and res["waiting"] and not res["ok"] and "wartet" in text
    p = box.script()
    for mode in (0o775, 0o757, 0o4755, 0o644):
        p.chmod(mode)
        assert box.job()[0] == 3, oct(mode)
    p.chmod(0o755)
    for d in ("usr", "usr/local", "usr/local/sbin"):
        for mode in (0o775, 0o757):
            (box.root / d).chmod(mode)
            rc, text, _ = box.job()
            assert rc == 3 and "schreibbar" in text, d
        (box.root / d).chmod(0o755)
    real = os.geteuid()
    monkeypatch.setattr(agent, "_access_owner", lambda root: real + 1)
    assert box.job()[0] == 3 and "gehört nicht root" in box.job()[1]
    monkeypatch.undo()
    p.unlink()
    (box.root / "tmp-skript").write_text(SCRIPT)
    (box.root / "tmp-skript").chmod(0o755)
    p.symlink_to(box.root / "tmp-skript")
    assert box.job()[0] == 3 and "Link" in box.job()[1]
    p.unlink()
    assert agent._passwd_entry(str(box.root), "zertdienst") is None and not box.sudo.exists()
    # Fedora: /usr/local/sbin ist ein Link auf bin – erlaubt; an andere Stellen nicht
    (box.root / "usr/local/sbin").rmdir()
    (box.root / "usr/local/sbin").symlink_to("bin")
    box.script(path="/usr/local/bin/hole-zertifikate")
    assert box.job()[0] == 0
    box.remove()
    (box.root / "usr/local/sbin").unlink()
    (box.root / "fremd").mkdir()
    (box.root / "usr/local/sbin").symlink_to(box.root / "fremd")
    assert box.job()[0] == 3 and "andere Stelle" in box.job()[1]


def test_script_is_installed_unless_forbidden_locally(box):
    want = {"script": SCRIPT, "sha256": SHA}
    target = box.root / PATH.lstrip("/")
    for config in (DENY, {"allow_service_scripts": "nein"}, {"allow_service_scripts": ""}):
        rc, text, res = box.job(spec=want, config=config)
        assert rc == 3 and not target.exists() and res["waiting"] and not res["script"]["allowed"]
    rc, text, res = box.job(spec=want, config=ALLOW)
    assert rc == 0 and target.read_text() == SCRIPT and target.stat().st_mode & 0o7777 == 0o755, text
    assert SCRIPT not in text.replace(json.dumps(SCRIPT), "") and SHA in text
    # eigene, unveränderte Datei: neue Fassung ohne Rückfrage
    new = SCRIPT + "# 2\n"
    want2 = {"script": new, "sha256": hashlib.sha256(new.encode()).hexdigest()}
    assert box.job(spec=want2, config=ALLOW)[0] == 0 and target.read_text() == new
    # von Hand geändert: nur nach Vorschau, und dann mit Unterschied
    target.write_text(new + "# lokal\n")
    assert box.problems() == ["script_changed"]
    rc, text, _ = box.job(spec=want2, config=ALLOW)
    assert rc == 4 and "lokal" in target.read_text()
    res = box.job("check", spec=want2, config=ALLOW)[2]
    assert res["script"]["action"] == "replace" and "-# lokal" in res["script"]["diff"]
    assert box.job(spec=want2, config=ALLOW, expect=res["expect"])[0] == 0 and target.read_text() == new
    # ohne Erlaubnis reicht eine abweichende Datei nicht
    target.write_text("#!/bin/sh\n")
    rc, text, _ = box.job(spec=want2, config=DENY)
    assert rc == 3 and "anderen Inhalt" in text
    target.write_text(new)
    rc, text = box.remove(remove_script=True)
    assert rc == 0 and not target.exists()


def test_foreign_script_is_never_overwritten_or_deleted(box):
    target = box.script("#!/bin/sh\n# fremd\n")
    want = {"script": SCRIPT, "sha256": SHA}
    rc, text, _ = box.job(spec=want, config=ALLOW)
    assert rc == 4 and "fremd" in target.read_text() and not box.sudo.exists()
    assert box.job()[0] == 0                                 # ohne eigenes Skript: vorhandene Datei nutzen
    rc, text = box.remove(remove_script=True)
    assert rc == 0 and target.exists() and "nicht von syschecker installiert" in text
    # kein Skript mit dem Namen eines Systemprogramms (läge im Suchpfad davor)
    (box.root / "usr/bin/apt-get").write_text("x")
    rc, text, _ = box.job(spec=dict(want, path="/usr/local/sbin/apt-get"), config=ALLOW)
    assert rc == 3 and "Programm des Systems" in text


def test_existing_accounts_stay_untouched(box):
    box.script()
    for name in ("ops", "www-data"):
        before = box.snapshot()
        rc, text, _ = box.job(spec={"name": name})
        assert rc == 3 and "gibt es hier schon" in text and box.snapshot() == before
        assert box.remove(name=name)[0] == 2 and box.snapshot() == before
    (box.root / "home/zertdienst").mkdir()
    assert box.job()[0] == 3 and "Ordner" in box.job()[1]
    (box.root / "home/zertdienst").rmdir()
    box.job()
    # Konto inzwischen von Hand neu angelegt (andere UID): nicht mehr unseres
    text = (box.root / "etc/passwd").read_text()
    (box.root / "etc/passwd").write_text(text.replace("zertdienst:x:990", "zertdienst:x:1005"))
    assert box.job()[0] == 3 and box.problems() == ["account"]
    rc, text = box.remove()
    assert rc == 0 and "bleibt" in text and agent._passwd_entry(str(box.root), "zertdienst")


def test_account_drift_links_and_leftovers(box):
    box.script()
    box.job()
    g = box.root / "etc/group"
    g.write_text(g.read_text().replace(":27:ops", ":27:ops,zertdienst"))
    box.lines("shadow", "zertdienst", "zertdienst:!:1:0:30::10:0:\n")
    assert box.problems() == ["group"]
    assert box.job()[0] == 0 and box.problems() == [] and agent._shadow_fields(str(box.root), "zertdienst")[1] == "*"
    # Link im Home führt nie an eine andere Stelle
    victim = box.root / "etc/shadow"
    before = victim.read_bytes()
    box.keys.unlink()
    box.keys.symlink_to(victim)
    assert box.job()[0] == 3 and victim.read_bytes() == before and "keys" in box.problems()
    box.keys.unlink()
    (box.root / "elsewhere").mkdir()
    box.keys.parent.rmdir()
    box.keys.parent.symlink_to(box.root / "elsewhere")
    assert box.job()[0] == 3 and os.listdir(box.root / "elsewhere") == []
    box.keys.parent.unlink()
    (box.root / "home/zertdienst/daten.txt").write_text("wichtig")
    rc, text = box.remove()
    assert rc == 0 and (box.root / "home/zertdienst/daten.txt").exists() and "weitere Dateien" in text


def test_sshd_settings(box):
    box.script()
    base = "authorizedkeysfile .ssh/authorized_keys\n"
    for conf, word in (("authorizedkeysfile /etc/ssh/keys/%u\n", "statt aus"), ("authorizedkeysfile none\n", "statt aus"),
                       (base + "pubkeyauthentication no\n", "Anmeldung mit Schlüssel"),
                       (base + "forcecommand internal-sftp\n", "ForceCommand")):
        box.sshd = conf
        rc, text, _ = box.job()
        assert rc == 3 and word in text and not box.sudo.exists()
    box.sshd = base + "allowusers ops\nallowusers admin@192.0.2.*\nallowgroups sudo\nauthorizedkeyscommand /usr/bin/x\n"
    res = box.job("check")[2]
    assert not res["blockers"] and len(res["warnings"]) == 3
    box.sshd = base + "allowusers zert*\n"
    assert box.job("check")[2]["warnings"] == []


def test_inventory_shows_no_admin(box):
    box.script()
    box.job()
    users = {u["name"]: u for u in agent.get_users(str(box.root))}
    assert not users["zertdienst"]["admin"] and users["ops"]["admin"] and users["zertdienst"]["password"] == "locked"
    a = agent.get_service_access(str(box.root))[0]
    assert (a["path"], a["sudo"], a["sha256"], a["problems"]) == (PATH, True, SHA, [])
    box.sudo.chmod(0o640)
    box.sudo.write_text("zertdienst ALL=(ALL) NOPASSWD: ALL\n")                     # geändert: wieder Administrator
    users = {u["name"]: u for u in agent.get_users(str(box.root))}
    assert users["zertdienst"]["admin"] and box.problems() == ["sudo"]


def test_normal_user_jobs_leave_service_accounts_alone(box):
    box.script()
    box.job()
    before = box.snapshot()
    root = str(box.root)
    assert agent.ensure_user({"name": "zertdienst", "ssh_keys": [key(5)], "sudo": True, "shell": "/bin/sh"}, root)[0] == 2
    assert agent.edit_user({"name": "zertdienst", "sudo": True}, root, box.run)[0] == 2
    assert agent.remove_user({"name": "zertdienst", "mode": "delete"}, root, box.run)[0] == 2
    assert box.snapshot() == before and agent._other_admins(root, "ops") == []


def test_proxmox_and_allowed_jobs_refuse(monkeypatch):
    job = {"type": "service_access", "params": {"action": "check", "spec": SPEC}}
    monkeypatch.setattr(agent, "service_access_job", lambda *a: pytest.fail("darf nicht laufen"))
    monkeypatch.setattr(agent, "is_proxmox_node", lambda: False)
    status, rc, out, _ = agent.execute_job(job, None, {"allowed_jobs": "upgrade,user_edit"})
    assert status == "failed" and "allowed_jobs" in out
    monkeypatch.setattr(agent, "is_proxmox_node", lambda: True)
    status, rc, out, _ = agent.execute_job(job, None, {"allowed_jobs": "all"})
    assert status == "failed" and "Proxmox-Node" in out and "service_access" not in agent.PVE_ALLOWED_JOBS


def test_server_cannot_lift_the_local_ban(tmp_path):
    """Kein Job schreibt allow_service_scripts; der einzige Schreibweg in agent.conf kennt nur git_roots."""
    conf = tmp_path / "agent.conf"
    conf.write_text("[agent]\nallow_service_scripts = false\n")
    config = {"_path": str(conf)}
    for root in ("/srv\nallow_service_scripts = true", "/srv\rallow_service_scripts=true"):
        assert agent.git_roots_set_job({"roots": [root]}, config)[0] == 2
    agent.git_roots_set_job({"roots": ["/srv"], "allow_service_scripts": "true"}, config)
    assert agent.load_config(str(conf))["allow_service_scripts"] == "false"


# -- echt: useradd, sudo und sshd dieses Rechners -----------------------------------------------------------------

REAL = "sc-test-dienst"
REAL_PATH = "/usr/local/sbin/sc-test-dienst-cmd"


@pytest.fixture
def real(tmp_path):
    need = ("sshd", "ssh", "ssh-keygen", "sudo", "visudo", "useradd", "chage")
    lock = open("/tmp/sc-test-dienst.lock", "w")        # laufen zwei Testrunden zugleich: nacheinander, es ist ein Konto
    fcntl.flock(lock, fcntl.LOCK_EX)
    if os.geteuid() != 0 or not all(shutil.which(n) for n in need) or agent._passwd_entry("/", REAL) \
            or os.path.exists("/" + agent.ACCESS_STATE) or agent.access_dir(REAL_PATH)[1]:
        pytest.skip("braucht root, sshd, sudo und ein System ohne Dienstzugänge")
    os.makedirs("/run/sshd", exist_ok=True)
    for n in ("host", "id", "other"):
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(tmp_path / n)], check=True)
    procs = []

    def start(pam):
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            port = s.getsockname()[1]
        conf = tmp_path / f"sshd{pam}"
        conf.write_text(f"Port {port}\nListenAddress 127.0.0.1\nHostKey {tmp_path / 'host'}\nUsePAM {pam}\n"
                        f"PidFile none\nPasswordAuthentication no\nAllowTcpForwarding yes\nSubsystem sftp internal-sftp\n")
        procs.append(subprocess.Popen(["/usr/sbin/sshd", "-D", "-e", "-f", str(conf)], stderr=subprocess.DEVNULL))
        for _ in range(50):
            try:
                socket.create_connection(("127.0.0.1", port), timeout=0.2).close()
                return port
            except OSError:
                time.sleep(0.1)
        pytest.skip("sshd startet nicht")

    def ssh(port, *args, key_file="id", timeout=10):
        return subprocess.run(
            ["ssh", "-F", "none", "-i", str(tmp_path / key_file), "-p", str(port), "-o", "BatchMode=yes",
             "-o", "IdentitiesOnly=yes", "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null",
             "-o", "LogLevel=ERROR", *args], stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=timeout)
    yield start, ssh, tmp_path
    had_dir = os.path.isdir("/" + os.path.dirname(agent.ACCESS_STATE)) and os.listdir("/" + os.path.dirname(agent.ACCESS_STATE))
    for p in procs:
        p.terminate()
        p.wait()
    agent.access_remove(REAL, remove_script=True)
    if agent._passwd_entry("/", REAL):
        subprocess.run(["userdel", "-r", REAL], capture_output=True)
    shutil.rmtree("/home/" + REAL, ignore_errors=True)
    for f in (REAL_PATH, "/" + agent.ACCESS_STATE, agent._access_sudo_file("/", REAL)):
        if os.path.exists(f):
            os.unlink(f)
    if had_dir == [os.path.basename(agent.ACCESS_STATE)]:
        os.rmdir("/" + os.path.dirname(agent.ACCESS_STATE))
    lock.close()


def test_real_sshd_allows_only_the_command(real):
    start, ssh, tmp = real
    script = '#!/bin/sh\necho "$(id -un) $# <$1>"\n'
    spec = {"name": REAL, "comment": "Prüfung: echt", "ssh_keys": [(tmp / "id.pub").read_text().strip()],
            "path": REAL_PATH, "sudo": True, "pass_original_command": True, "script": script,
            "sha256": hashlib.sha256(script.encode()).hexdigest()}

    def job(action="apply", config=ALLOW, **changes):
        status, rc, out, _ = agent.execute_job({"type": "service_access", "params": {
            "action": action, "spec": dict(spec, **changes)}}, None, config)
        return status, out
    status, out = job(config=DENY)
    assert status == "failed" and not os.path.exists(REAL_PATH) and not agent._passwd_entry("/", REAL)
    status, out = job()
    assert status == "success", out
    st = os.stat(REAL_PATH)
    assert (st.st_uid, st.st_gid, st.st_mode & 0o7777) == (0, 0, 0o755)
    st = os.stat(agent._access_sudo_file("/", REAL))
    assert (st.st_uid, st.st_gid, st.st_mode & 0o7777) == (0, 0, 0o440)
    entry = agent._passwd_entry("/", REAL)
    assert int(entry[2]) < 1000 and os.stat(entry[5] + "/.ssh/authorized_keys").st_uid == int(entry[2])
    assert "nichts geändert" in job()[1]
    assert agent.get_service_access()[0]["problems"] == []
    assert not next(u for u in agent.get_users() if u["name"] == REAL)["admin"]
    who = f"{REAL}@127.0.0.1"
    for port in (start("yes"), start("no")):
        # Anfrage kommt als EIN Argument an und wird nicht von einer Shell ausgewertet
        r = ssh(port, who, 'liste; id "a b" $(id) `id`')
        assert r.stdout == 'root 1 <liste; id "a b" $(id) `id`>\n', r.stderr
        assert ssh(port, who).stdout == "root 1 <>\n"                                # keine Shell
        r = ssh(port, "-tt", who, "sh")
        assert "PTY allocation request failed" in r.stderr and r.stdout == "" and r.returncode != 0
        assert ssh(port, "-s", who, "sftp").stdout.startswith("root 1 <")            # kein SFTP
        assert ssh(port, "-W", f"127.0.0.1:{port}", who).returncode != 0             # keine Weiterleitung
        r = ssh(port, "-o", "ExitOnForwardFailure=yes", "-R", "0:127.0.0.1:1", who, "x")
        assert r.returncode != 0 and "root" not in r.stdout
        assert ssh(port, who, "x", key_file="other").returncode != 0                 # fremder Schlüssel
    as_user = ["setpriv", f"--reuid={entry[2]}", f"--regid={entry[3]}", "--clear-groups", "sudo", "-n"]
    assert subprocess.run(as_user + ["id"], capture_output=True).returncode != 0
    # ohne Anfrage: Argument kommt nicht an und wäre auch direkt verboten
    assert job(pass_original_command=False)[0] == "success"
    assert ssh(port, who, "liste").stdout == "root 0 <>\n"
    assert subprocess.run(as_user + [REAL_PATH, "x"], capture_output=True).returncode != 0
    # Absender: falsche Adresse abgelehnt, richtige erlaubt
    assert job(**{"from": ["192.0.2.0/24"]})[0] == "success" and ssh(port, who, "x").returncode != 0
    assert job(**{"from": ["127.0.0.0/8"]})[0] == "success" and ssh(port, who, "x").stdout == "root 1 <x>\n"
    # ohne sudo läuft der Befehl als das Konto
    assert job(sudo=False)[0] == "success" and ssh(port, who, "x").stdout == f"{REAL} 1 <x>\n"
    assert subprocess.run(as_user + [REAL_PATH], capture_output=True).returncode != 0
    status, rc, out, _ = agent.execute_job({"type": "service_access", "params": {
        "action": "remove", "name": REAL, "remove_script": True}}, None, ALLOW)
    assert status == "success" and not agent._passwd_entry("/", REAL) and not os.path.exists(REAL_PATH), out
    assert not os.path.exists(entry[5]) and ssh(port, who, "x").returncode != 0
