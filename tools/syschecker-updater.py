#!/usr/bin/env python3
"""syschecker-Updater – läuft auf dem syschecker-Host (systemd-Timer, jede Minute, als root).

Eingerichtet mit ``sudo sh tools/install-updater.sh --url https://… --token upd_…``. Ablauf je Lauf:

1. ``git fetch --tags`` im Repository der Installation (als dessen Besitzer – mit dessen Zugang zu GitHub)
2. neuere Releases (Tags ``vX.Y.Z``) samt Abschnitt aus ``CHANGELOG.md`` an syschecker melden
3. fragen, ob ein Update angefordert ist; wenn ja:
   Datenbank sichern → Tag auschecken → neu bauen/starten → warten, bis syschecker die neue Version meldet.
   Klappt das nicht innerhalb von 5 Minuten: zurück auf den vorigen Stand, neu starten, Fehler melden.

Signierte Releases: Sobald unter Verwaltung → syschecker aktualisieren ein Release-Schlüssel hinterlegt ist, übernimmt
der Updater ihn nach ``/etc/syschecker-release-signers`` und meldet und installiert nur noch Tags mit gültiger
SSH-Signatur eines dieser Schlüssel (``git verify-tag``); ausgecheckt wird genau der geprüfte Commit. Übernommen wird
nur einmal: Hat der Host Schlüssel, ändert sie nur noch root auf dem Host (install-updater.sh --signer). Wer das
Repository oder den syschecker-Server verändert, kann sie also nicht austauschen.

Nur Python-Standardbibliothek. Konfiguration: /etc/syschecker-updater.conf (KEY=Wert).
"""

import base64
import hashlib
import json
import os
import pwd
import re
import ssl
import subprocess
import sys
import time
import urllib.error
import urllib.request

CONF = os.environ.get("SYSCHECKER_UPDATER_CONF", "/etc/syschecker-updater.conf")
TAG_RE = re.compile(r"^v(\d+)\.(\d+)\.(\d+)$")
HEALTH_WAIT = 300
SIGNERS_FILE = os.environ.get("SYSCHECKER_SIGNERS_FILE", "/etc/syschecker-release-signers")
KEY_RE = re.compile(r"^(sk-)?(ssh|ecdsa)-[a-z0-9@.-]+ [A-Za-z0-9+/]+={0,3}$")


def load_conf(path=CONF):
    conf = {}
    with open(path) as fh:
        for line in fh:
            line = line.strip()
            if line and not line.startswith("#") and "=" in line:
                k, v = line.split("=", 1)
                conf[k.strip()] = v.strip().strip('"').strip("'")
    return conf


class Updater:
    def __init__(self, conf, runner=None, sleep=time.sleep):
        self.conf = conf
        self.repo = conf["REPO_DIR"]
        self.url = conf["URL"].rstrip("/")
        self.token = conf["TOKEN"]
        self.mode = conf.get("MODE") or "compose"
        self.run = runner or self._run
        self.sleep = sleep
        self.log_buf = []
        self.unsigned = []
        self.old_images = set()
        ctx = None
        if conf.get("CA_FILE") and os.path.exists(conf["CA_FILE"]):
            ctx = ssl.create_default_context(cafile=conf["CA_FILE"])
        self.ctx = ctx

    # -- Hilfen ----------------------------------------------------------
    def _run(self, cmd, as_owner=False, timeout=1800):
        if as_owner:
            owner = pwd.getpwuid(os.stat(self.repo).st_uid).pw_name
            if owner != "root":
                cmd = ["runuser", "-u", owner, "--"] + cmd
        p = subprocess.run(cmd, cwd=self.repo, capture_output=True, text=True, timeout=timeout)
        return p.returncode, (p.stdout or "") + (p.stderr or "")

    def git(self, *args):
        return self.run(["git"] + list(args), as_owner=True)

    def api(self, method, path, body=None, timeout=30):
        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(self.url + path, data=data, method=method, headers={
            "Authorization": "Bearer " + self.token, "Content-Type": "application/json",
            "User-Agent": "syschecker-updater"})
        with urllib.request.urlopen(req, timeout=timeout, context=self.ctx) as resp:
            return json.loads(resp.read() or b"{}")

    def say(self, text):
        line = time.strftime("%H:%M:%S ") + text
        print(line, flush=True)
        self.log_buf.append(line + "\n")

    def report(self, **body):
        """Zustand melden; Ablauf seit der letzten Meldung mitschicken. Server gerade weg (Neustart): später."""
        if self.log_buf:
            body["log"] = "".join(self.log_buf)
        try:
            self.api("POST", "/api/v1/updater/status", dict(body, mode=self.mode))
            self.log_buf = []
            return True
        except (urllib.error.URLError, OSError, ValueError):
            return False

    # -- Signaturen -------------------------------------------------------
    @property
    def signers(self):
        return self.conf.get("ALLOWED_SIGNERS") or ""

    def verify(self, tag):
        """(geprüft, Commit) – geprüft ist True/False mit ALLOWED_SIGNERS, sonst None (keine Prüfung)."""
        if not self.signers:
            return None, None
        if not os.path.isfile(self.signers):
            return False, None
        rc, _ = self.git("-c", "gpg.format=ssh", "-c", "gpg.ssh.program=ssh-keygen",
                         "-c", "gpg.ssh.allowedSignersFile=" + self.signers, "verify-tag", tag)
        if rc != 0:
            return False, None
        # Name im signierten Tag: sonst ließe sich ein altes, gültig signiertes Release unter neuer Nummer anbieten
        rc, name = self.git("for-each-ref", "--format=%(tag)", "refs/tags/" + tag)
        if rc != 0 or name.strip() != tag:
            return False, None
        rc, sha = self.git("rev-parse", tag + "^{commit}")
        return (True, sha.strip()) if rc == 0 else (False, None)

    def can_verify(self):
        """'' oder warum dieser Host keine SSH-Signaturen prüfen kann (Git ab 2.34 und ssh-keygen)."""
        rc, out = self.git("--version")
        m = re.search(r"(\d+)\.(\d+)", out)
        if rc != 0 or not m or (int(m.group(1)), int(m.group(2))) < (2, 34):
            return "Git auf dem syschecker-Host ist zu alt (%s) – nötig ist 2.34 oder neuer" % (
                m.group(0) if m else "unbekannt")
        try:
            self.run(["ssh-keygen", "-?"])
        except OSError:
            return "Auf dem syschecker-Host fehlt ssh-keygen (Paket openssh-client)"
        return ""

    def adopt_signers(self, keys):
        """Release-Schlüssel aus syschecker einmalig übernehmen. Gibt '' oder den Hinderungsgrund zurück."""
        if self.signers or not isinstance(keys, list):
            return ""
        keys = [k for k in keys if isinstance(k, str) and KEY_RE.match(k)]
        if not keys:
            return ""
        problem = self.can_verify()
        if problem:
            return problem
        try:
            write_file(SIGNERS_FILE, "".join(signer_line(k) for k in keys), 0o644)
            save_conf("ALLOWED_SIGNERS", SIGNERS_FILE)
        except OSError as e:
            return "Schlüssel ließ sich nicht speichern: %s" % e
        self.conf["ALLOWED_SIGNERS"] = SIGNERS_FILE
        print("Release-Schlüssel übernommen (%s) – ab jetzt nur noch signierte Releases" % SIGNERS_FILE, flush=True)
        return ""

    def fingerprints(self):
        """Fingerabdrücke der Schlüssel, denen dieser Host vertraut."""
        out = []
        try:
            with open(self.signers) as fh:
                for line in fh:
                    m = re.search(r"(?:ssh|ecdsa)-\S+\s+(AAAA[A-Za-z0-9+/=]+)", line)
                    if m and not line.startswith("#"):
                        digest = hashlib.sha256(base64.b64decode(m.group(1))).digest()
                        out.append("SHA256:" + base64.b64encode(digest).decode().rstrip("="))
        except (OSError, ValueError):
            pass
        return out

    def repo_url(self):
        """Adresse des Repositories als https (ohne Zugangsdaten) – für den Befehl zum Signieren."""
        rc, out = self.git("remote", "get-url", "origin")
        url = out.strip() if rc == 0 else ""
        m = re.match(r"^(?:ssh://)?git@([^:/]+)(?::\d+/|[:/])(.+)$", url)
        if m:
            host = "github.com" if m.group(1) == "ssh.github.com" else m.group(1)
            return "https://%s/%s" % (host, m.group(2))
        return re.sub(r"^https://[^/@]*@", "https://", url) if url.startswith("https://") else ""

    # -- Releases --------------------------------------------------------
    def releases(self, current):
        rc, out = self.git("tag", "-l", "v*")
        cur = tuple(int(x) for x in current.split(".")) if re.match(r"^\d+\.\d+\.\d+$", current or "") else (0,)
        found = []
        for tag in out.split():
            m = TAG_RE.match(tag.strip())
            if m and tuple(int(x) for x in m.groups()) > cur:
                found.append((tuple(int(x) for x in m.groups()), tag.strip()))
        found.sort(reverse=True)
        out_list = []
        for _, tag in found[:10]:
            version = tag[1:]
            _, date = self.git("log", "-1", "--format=%cs", tag)
            _, changelog = self.git("show", "%s:CHANGELOG.md" % tag)
            signed, _ = self.verify(tag)
            if signed is False:                 # Signatur verlangt, aber fehlt/ungültig: nicht anbieten
                self.unsigned.append(version)
                continue
            out_list.append({"version": version, "date": date.strip()[:10], "notes": section(changelog, version),
                             "signed": signed})
        return out_list

    # -- ein Lauf ----------------------------------------------------------
    def tick(self):
        rc, out = self.git("fetch", "--tags", "--quiet", "--force")
        poll = self.api("GET", "/api/v1/updater/poll")
        current = poll.get("current") or ""
        self.unsigned = []
        problem = self.adopt_signers(poll.get("signers"))
        body = {"available": self.releases(current), "signatures": bool(self.signers), "unsigned": self.unsigned,
                "signer_fps": self.fingerprints() if self.signers else [], "signature_problem": problem,
                "repo": self.repo_url()}
        if rc != 0:
            body["message"] = "git fetch fehlgeschlagen: " + out.strip()[-300:]
        elif self.unsigned:
            body["message"] = ("Nicht angeboten, weil ohne gültige Signatur: " + ", ".join(self.unsigned) +
                               (" (Datei %s fehlt)" % self.signers if not os.path.isfile(self.signers) else ""))
        self.report(**body)
        if poll.get("update"):
            self.update(poll["update"], current)

    def deploy(self):
        if self.mode == "systemd":
            venv = self.conf.get("VENV") or "/opt/syschecker/venv"
            rc, out = self.run([os.path.join(venv, "bin", "pip"), "install", "--quiet", "."])
            if rc == 0:
                rc, out2 = self.run(["systemctl", "restart", self.conf.get("SERVICE") or "syschecker-server"])
                out += out2
            return rc, out
        compose = ["docker", "compose", "-f", self.conf.get("COMPOSE_FILE") or "deploy/docker-compose.yml"]
        # Grundabbild (python:…-slim) und Caddy/PostgreSQL frisch holen, sonst bleiben deren Sicherheitsupdates
        # liegen; ohne Netz zum Docker-Hub mit dem vorhandenen Abbild weiter
        out = ""
        rc, o = self.run(compose + ["pull", "--quiet", "--ignore-buildable"], timeout=1800)
        out += o
        rc, o = self.run(compose + ["build", "--pull"], timeout=3600)
        out += o
        if rc != 0:
            rc, o = self.run(compose + ["build"], timeout=3600)
            out += o
            if rc != 0:
                return rc, out
        before = self.images(compose)
        rc, o = self.run(compose + ["up", "-d", "--remove-orphans"], timeout=3600)
        self.old_images = before - self.images(compose) if rc == 0 else set()
        return rc, out + o

    def images(self, compose):
        rc, out = self.run(compose + ["images", "-q"], timeout=120)
        return set(re.findall(r"^[0-9a-f]{12,64}$", out, re.M)) if rc == 0 else set()

    def tidy(self):
        """Nach gelungenem Update: abgelöste Abbilder und alten Bau-Zwischenspeicher löschen – sonst wächst die Platte
        mit jedem Update um einige hundert MB. Was noch benutzt wird oder einen Namen hat, lässt Docker stehen."""
        for i in sorted(self.old_images):
            rc, out = self.run(["docker", "image", "inspect", "-f", "{{len .RepoTags}}", i], timeout=60)
            if rc == 0 and out.strip() == "0":
                rc, _ = self.run(["docker", "image", "rm", i], timeout=300)
                if rc == 0:
                    self.say("Altes Abbild %s entfernt" % i[:12])
        self.old_images = set()
        if self.mode != "systemd":
            self.run(["docker", "builder", "prune", "-f", "--filter", "until=168h"], timeout=600)

    def wait_for(self, version):
        deadline = time.time() + HEALTH_WAIT
        while time.time() < deadline:
            try:
                if self.api("GET", "/api/v1/updater/poll", timeout=10).get("current") == version:
                    return True
            except (urllib.error.URLError, OSError, ValueError):
                pass
            self.sleep(5)
        return False

    def update(self, version, current):
        tag = "v" + version
        self.say("Update %s → %s beginnt" % (current, version))
        self.report(state="running", target=version, message="läuft")
        try:
            name = self.api("POST", "/api/v1/updater/backup", {}, timeout=600).get("name")
            self.say("Datenbank gesichert: %s" % name)
        except (urllib.error.URLError, OSError, ValueError) as e:
            self.say("Sicherung fehlgeschlagen (%s) – Update abgebrochen" % e)
            self.report(state="failed", target=version, message="Sicherung vor dem Update fehlgeschlagen: %s" % e)
            return
        rc, dirty = self.git("status", "--porcelain", "--untracked-files=no")
        if dirty.strip():
            self.say("Geänderte Dateien im Repository:\n" + dirty)
            self.report(state="failed", target=version,
                        message="Im Repository der Installation sind Dateien geändert – erst einchecken oder verwerfen "
                                "(git status), dann erneut versuchen")
            return
        signed, commit = self.verify(tag)
        if signed is False:
            self.say("Signatur von %s fehlt oder ist ungültig (%s) – Update abgelehnt" % (tag, self.signers))
            self.report(state="failed", target=version,
                        message="Release %s ist nicht mit einem erlaubten Schlüssel signiert – Update abgelehnt" % tag)
            return
        if signed:
            self.say("Signatur von %s geprüft (Commit %s)" % (tag, commit[:12]))
        _, prev = self.git("rev-parse", "HEAD")
        _, branch = self.git("symbolic-ref", "-q", "--short", "HEAD")
        prev, branch = prev.strip(), branch.strip()
        rc, out = self.git("checkout", "-q", commit or tag)      # genau der geprüfte Commit
        if rc != 0:
            self.say(out)
            self.report(state="failed", target=version, message="git checkout %s fehlgeschlagen" % tag)
            return
        self.say("%s ausgecheckt – baue und starte neu (%s)" % (tag, self.mode))
        self.report(state="running", target=version)
        rc, out = self.deploy()
        self.say(out.strip()[-4000:] or "(keine Ausgabe)")
        if rc == 0 and self.wait_for(version):
            self.say("syschecker %s läuft" % version)
            self.tidy()
            for _ in range(10):
                if self.report(state="ok", target=version, message="Von %s auf %s aktualisiert" % (current, version)):
                    break
                self.sleep(5)
            return
        why = "Neustart fehlgeschlagen (Rückgabe %s)" % rc if rc != 0 else \
            "syschecker meldet sich nach %d s nicht mit Version %s" % (HEALTH_WAIT, version)
        self.say(why + " – gehe zurück auf %s" % (branch or prev[:10]))
        self.git("checkout", "-q", branch or prev)
        rc2, out2 = self.deploy()
        self.say(out2.strip()[-2000:] or "(keine Ausgabe)")
        back = rc2 == 0 and self.wait_for(current)
        if back:
            self.tidy()
        msg = why + (". Zurück auf %s – läuft wieder." % current if back else
                     ". Zurückgehen ist ebenfalls fehlgeschlagen – bitte auf dem Host prüfen "
                     "(Sicherung: Verwaltung → Backup)")
        for _ in range(30):
            if self.report(state="rolled_back" if back else "failed", target=version, message=msg):
                break
            self.sleep(10)


def signer_line(key):
    return 'release@syschecker namespaces="git,syschecker-release" %s\n' % key


def write_file(path, text, mode):
    """Datei in einem Zug ersetzen – nie halb geschrieben."""
    tmp = path + ".neu"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
    with os.fdopen(fd, "w") as fh:
        fh.write(text)
    os.chmod(tmp, mode)
    os.replace(tmp, path)


def save_conf(key, value, path=None):
    """Eine Einstellung in der Konfiguration setzen, der Rest bleibt."""
    path = path or CONF
    with open(path) as fh:
        lines = [ln for ln in fh.read().splitlines() if ln.split("=", 1)[0].strip() != key]
    write_file(path, "\n".join(lines + ["%s=%s" % (key, value)]) + "\n", 0o600)


def section(changelog, version):
    """Abschnitt „## [X.Y.Z] …“ aus CHANGELOG.md (bis zum nächsten „## “)."""
    out, inside = [], False
    for line in (changelog or "").splitlines():
        if line.startswith("## "):
            if inside:
                break
            inside = ("[%s]" % version) in line or line[3:].strip().startswith(version)
            continue
        if inside:
            out.append(line)
    return "\n".join(out).strip()


def main():
    try:
        conf = load_conf()
    except OSError as e:
        print("Konfiguration fehlt (%s) – sudo sh tools/install-updater.sh ausführen" % e, file=sys.stderr)
        return 2
    try:
        Updater(conf).tick()
    except urllib.error.HTTPError as e:
        print("syschecker antwortet mit HTTP %s – Token gültig? (Verwaltung → syschecker aktualisieren)" % e.code,
              file=sys.stderr)
        return 1
    except (urllib.error.URLError, OSError) as e:
        print("syschecker nicht erreichbar: %s" % e, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
