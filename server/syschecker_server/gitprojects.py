"""Git-Projekte auf Servern: Repository binden (oder klonen), Stand regelmäßig abgleichen, pull mit Startskript.

Der Agent arbeitet nur in Verzeichnissen unter `git_roots` (agent.conf) und als Besitzer des Repos. Für den Zugriff
auf GitHub legt er je Projekt einen Deploy-Key an und trägt ihn im Repository ein (core.sshCommand) – danach geht
auch ein normales „git pull“ von Hand ohne Rückfrage. Das Startskript muss im Repository eingecheckt sein.
"""

from __future__ import annotations

import json
import re
import time

from .db import Database, now
from .plural import count as pl_count

MARK = "SYSCHECKER_GIT_STATUS "
JOBS = ("git_status", "git_pull", "git_script", "git_keygen", "git_clone")
# Automatischer Abgleich: erst der dritte Fehlschlag in Folge gilt als Fehler (Netz, DNS, Firewall wackeln oft nur
# kurz); dazwischen nach 1 bzw. 3 Minuten neu versuchen. Von Hand gestartete Jobs melden sofort.
RETRY_ATTEMPTS = 3
RETRY_DELAYS = (60, 180)
PATH_RE = re.compile(r"^(/[A-Za-z0-9._@+-]+)+$")
USER_RE = re.compile(r"^[a-z_][a-z0-9_-]{0,31}\$?$")
SCRIPT_RE = re.compile(r"^[A-Za-z0-9_.][A-Za-z0-9_./-]{0,199}$")
BRANCH_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/-]{0,199}$")
NAME_RE = re.compile(r"^[^\x00-\x1f<>]{1,80}$")
URL_RE = re.compile(r"^(ssh://[A-Za-z0-9._-]+@[A-Za-z0-9.-]+(:\d+)?/[A-Za-z0-9._/~-]+|"
                    r"[A-Za-z0-9._-]+@[A-Za-z0-9.-]+:[A-Za-z0-9._/~-]+|"
                    r"https://[A-Za-z0-9.-]+(:\d+)?/[A-Za-z0-9._/~-]+)$")
ACTIONS = {"off": "nur anzeigen", "notify": "melden, wenn es einen neuen Stand gibt",
           "pull": "automatisch aktualisieren (pull + Startskript)"}
INTERVALS = {0: "aus", 5: "alle 5 Minuten", 15: "alle 15 Minuten", 60: "stündlich", 360: "alle 6 Stunden",
             1440: "täglich"}

# --------------------------------------------------------------------------
# Projekte
# --------------------------------------------------------------------------

def _decorate(p: dict) -> dict:
    p["status"] = json.loads(p.pop("status_json") or "{}")
    st = p["status"]
    m = re.search(r"github\.com[:/]([A-Za-z0-9._-]+)/([A-Za-z0-9._-]+?)(\.git)?/?$",
                  st.get("remote") or p.get("clone_url") or "")
    p["deploy_keys_url"] = f"https://github.com/{m.group(1)}/{m.group(2)}/settings/keys/new" if m else ""
    # Link je Commit (GitHub, GitLab, Gitea: …/commit/<sha>)
    w = re.match(r"^(?:git@([A-Za-z0-9.-]+):|https://([A-Za-z0-9.-]+)/)([A-Za-z0-9._/-]+?)(?:\.git)?/?$",
                 st.get("remote") or p.get("clone_url") or "")
    p["commit_url"] = f"https://{w.group(1) or w.group(2)}/{w.group(3)}/commit/" if w else ""
    p["state"] = ("uncloned" if p.get("clone_url") and not st.get("head") else
                  "unknown" if not p["checked_at"] else "error" if st.get("fetch_error")
                  else "dirty" if st.get("dirty") else "detached" if st.get("branch") == "HEAD" else "behind" if st.get("behind")
                  else "ahead" if st.get("ahead") else "current")
    # syschecker selbst: Der Updater holt den signierten Release-Stand (Tag) – dort ist nie ein Branch ausgecheckt
    p["is_syschecker"] = bool(re.search(r"[/:](syschecker|system-checker)(\.git)?/?$",
                                        st.get("remote") or p.get("clone_url") or "", re.I))
    return p


def next_check(p: dict) -> int | None:
    """Wann der nächste automatische Abgleich fällig ist (None = keiner). Auch fehlgeschlagene Versuche zählen;
    nach einem kurzen Fehlschlag kommt die Wiederholung früher."""
    if not p["interval_min"] or p["state"] == "uncloned":
        return None                               # erst klonen – bis dahin gibt es nichts abzugleichen
    since = max(p["checked_at"] or 0, p.get("last_job_at") or 0)
    due = since + p["interval_min"] * 60 if since else 0
    return int(min(due, p["retry_at"]) if p.get("retry_at") else due)


def _job_error(output: str | None) -> str:
    """Letzte aussagekräftige Zeile eines fehlgeschlagenen Jobs (ohne Status-Zeile des Agents)."""
    lines = [x.strip() for x in (output or "").splitlines() if x.strip() and not x.startswith(MARK)]
    return (lines[-1] if lines else "ohne Ausgabe")[:300]


def list_projects(db: Database, host_id: str | None = None) -> list[dict]:
    """Projekte mit Stand; ist der letzte Job fehlgeschlagen, steht sein Fehler in last_error (für die Karte)."""
    sql = ("SELECT g.*, h.hostname, s.name AS set_name, j.status AS last_job_status, j.type AS last_job_type, "
           "j.output AS last_job_output, j.created_at AS last_job_at FROM git_projects g JOIN hosts h ON h.id = g.host_id "
           "LEFT JOIN git_sets s ON s.id = g.set_id LEFT JOIN jobs j ON j.id = g.last_job_id "
           + ("WHERE g.host_id = ? " if host_id else "") + "ORDER BY h.hostname, g.name")
    out = []
    for p in db.query(sql, (host_id,) if host_id else ()):
        output = p.pop("last_job_output")
        p["last_error"] = _job_error(output) if p["last_job_status"] == "failed" else ""
        p = _decorate(p)
        # Verzeichnis ist (noch) kein Repository: Karte bietet Adresse + „Jetzt klonen“ an
        p["missing"] = not p["status"].get("head") and bool(p.get("clone_url") or "ist kein Git-Repository" in
                                                             p["last_error"] or "fehlt" in p["last_error"])
        p["busy"] = busy_info(db, p)
        p["next_check_at"] = next_check(p)
        out.append(p)
    return out


def busy_info(db: Database, p: dict) -> dict | None:
    """Läuft oder wartet gerade ein Git-Job für das Projekt? Dann zeigt die Karte das statt „neuer Stand“ und graut die
    Knöpfe aus. Ein nur wartender automatischer Abgleich zählt nicht – eine Aktion von Hand ersetzt ihn (make_room)."""
    if p.get("wait_job_id"):
        w = db.one("SELECT id, type, status FROM jobs WHERE id = ? AND status IN ('pending', 'running')",
                   (p["wait_job_id"],))
        if w:                                     # gemeinsames Projekt: Git fehlte auf der Maschine (gitsets.py)
            return {"job_id": w["id"], "type": w["type"], "status": w["status"], "label": "Git wird installiert …"}
    job = active_job(db, p)
    if not job or (job["type"] == "git_status" and job["status"] == "pending"):
        return None
    running = job["status"] == "running"
    labels = {"git_pull": ("wird aktualisiert …", "Aktualisieren wartet …"),
              "git_script": ("Startskript läuft …", "Startskript wartet …"),
              "git_status": ("wird abgeglichen …", "Abgleich wartet …"),
              "git_clone": ("wird geklont …", "Klonen wartet …"),
              "git_keygen": ("Deploy-Key wird angelegt …", "Deploy-Key wartet …")}
    label = labels.get(job["type"], ("Git-Job läuft …", "Git-Job wartet …"))[0 if running else 1]
    params = json.loads(job.get("params_json") or "{}")
    if job["type"] == "git_pull" and params.get("script_only"):
        label = "Startskript läuft …" if running else "Startskript wartet …"
    return {"job_id": job["id"], "type": job["type"], "status": job["status"], "label": label}


def get(db: Database, pid: int) -> dict | None:
    p = db.one("SELECT g.*, h.hostname FROM git_projects g JOIN hosts h ON h.id = g.host_id WHERE g.id = ?", (pid,))
    return _decorate(p) if p else None


def clean(body: dict, partial: bool = False) -> dict:
    """Eingaben prüfen (Formular und API)."""
    out: dict = {}

    def has(k):
        return k in body or not partial
    if has("path"):
        path = str(body.get("path") or "").rstrip("/")
        if not PATH_RE.match(path) or "/../" in path + "/" or "/./" in path + "/":
            raise ValueError("Pfad: absolut, z. B. /srv/app")
        out["path"] = path
    if has("name"):
        name = str(body.get("name") or "").strip() or (out.get("path") or "").rsplit("/", 1)[-1]
        if not NAME_RE.match(name):
            raise ValueError("Name fehlt oder ungültig")
        out["name"] = name
    if has("run_as"):
        run_as = str(body.get("run_as") or "").strip()
        if run_as and not USER_RE.match(run_as):
            raise ValueError("Benutzer: Linux-Benutzername (leer = Besitzer des Verzeichnisses)")
        out["run_as"] = run_as
    if has("branch"):
        branch = str(body.get("branch") or "").strip()
        if branch and (not BRANCH_RE.match(branch) or ".." in branch):
            raise ValueError("Ungültiger Branch")
        out["branch"] = branch
    if has("script"):
        script = str(body.get("script") or "").strip()
        script = script[2:] if script.startswith("./") else script
        if script and (not SCRIPT_RE.match(script) or ".." in script.split("/") or script.startswith("/")):
            raise ValueError("Startskript: Datei im Repository, relativ angegeben (z. B. deploy.sh oder "
                             "scripts/restart.sh)")
        out["script"] = script
    if has("script_always"):
        out["script_always"] = 1 if body.get("script_always") else 0
    if has("script_clone"):
        out["script_clone"] = 1 if body.get("script_clone") else 0        # auch gleich nach dem ersten Klonen
    if has("script_root"):
        # Startskript als root (z. B. Installationsskript mit Docker) – Git selbst bleibt beim Besitzer des Repos
        out["script_root"] = 1 if body.get("script_root") else 0
    if has("script_timeout"):
        try:
            out["script_timeout"] = max(10, min(int(body.get("script_timeout") or 600), 3600))
        except (TypeError, ValueError):
            raise ValueError("Zeitlimit des Startskripts: Sekunden (10–3600)")
    if has("interval_min"):
        try:
            iv = int(body.get("interval_min") if body.get("interval_min") is not None else 15)
        except (TypeError, ValueError):
            raise ValueError("Abgleich: Minuten")
        if iv not in INTERVALS:
            raise ValueError("Abgleich: " + ", ".join(f"{k} ({v})" for k, v in INTERVALS.items()))
        out["interval_min"] = iv
    if has("checks"):
        from .verify import format_checks, parse
        checks = str(body.get("checks") or "").strip()
        out["checks"] = format_checks(parse(checks)) if checks else ""    # prüft und vereinheitlicht die Zeilen
    if has("action"):
        action = body.get("action") or "notify"
        if action not in ACTIONS:
            raise ValueError("Aktion: off, notify oder pull")
        out["action"] = action
    return out


def create(db: Database, host: dict, body: dict, user: str) -> dict:
    data = clean(body)
    if db.one("SELECT 1 AS x FROM git_projects WHERE host_id = ? AND path = ?", (host["id"], data["path"])):
        raise ValueError("Dieses Verzeichnis ist auf dem Host schon als Projekt eingetragen")
    cur = db.execute("INSERT INTO git_projects(host_id, name, path, run_as, branch, script, script_always, script_clone, "
                     "script_timeout, script_root, interval_min, action, checks, created_at, created_by) "
                     "VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                     (host["id"], data["name"], data["path"], data["run_as"], data["branch"], data["script"],
                      data["script_always"], data["script_clone"], data["script_timeout"], data["script_root"], data["interval_min"],
                      data["action"], data["checks"], now(), user))
    db.audit(user, "git.project_add", f"{host['hostname']}: {data['path']}"
                                      + (" (Startskript als root)" if data["script_root"] else ""))
    return get(db, cur.lastrowid)


SET_LOCKED = ("Dieses Projekt gehört zu einem gemeinsamen Projekt auf mehreren Maschinen – die Einstellungen dort ändern "
              "oder das Projekt zuerst daraus lösen")


def update(db: Database, p: dict, body: dict, user: str, from_set: bool = False) -> dict:
    if p.get("set_id") and not from_set:
        raise ValueError(SET_LOCKED)
    data = clean(body, partial=True)
    data.pop("path", None)                               # anderes Verzeichnis = anderes Projekt
    if data:
        db.execute(f"UPDATE git_projects SET {', '.join(f'{k} = ?' for k in data)} WHERE id = ?",
                   (*data.values(), p["id"]))
        db.audit(user, "git.project_edit", f"{p['hostname']}: {p['path']}"
                                           + (" (Startskript als root)" if data.get("script_root") else ""))
    return get(db, p["id"])


def delete(db: Database, p: dict, user: str) -> None:
    db.execute("DELETE FROM git_projects WHERE id = ?", (p["id"],))
    db.audit(user, "git.project_delete", f"{p['hostname']}: {p['path']} (auf dem Host bleibt alles, wie es ist)")


# --------------------------------------------------------------------------
# Jobs
# --------------------------------------------------------------------------

def job_params(p: dict, jtype: str, extra: dict | None = None) -> dict:
    params = {"path": p["path"], "run_as": p["run_as"]}
    if jtype in ("git_pull", "git_script"):
        params.update(branch=p["branch"], script=p["script"], script_always=bool(p["script_always"]),
                      script_timeout=p["script_timeout"], script_root=bool(p.get("script_root")))
    params.update(extra or {})
    return params


RECOMMENDED_ROOT = "/srv"     # FHS: Daten der Dienste, die dieser Server anbietet – muss noch nicht existieren


def repo_name(url: str) -> str:
    """Verzeichnisname aus der Repository-Adresse: git@github.com:firma/shop.git -> shop."""
    tail = re.split(r"[/:]", str(url or "").strip().rstrip("/"))[-1]
    tail = tail[:-4] if tail.endswith(".git") else tail
    name = re.sub(r"[^A-Za-z0-9._-]+", "-", tail).strip(".-")
    return name or "app"


def ssh_url(url: str) -> str:
    """https://github.com/firma/shop(.git) -> git@github.com:firma/shop.git; '' wenn es keine solche Adresse ist."""
    m = re.match(r"^https://([A-Za-z0-9.-]+)/([A-Za-z0-9._-]+)/([A-Za-z0-9._-]+?)(\.git)?/?$", str(url or "").strip())
    return f"git@{m.group(1)}:{m.group(2)}/{m.group(3)}.git" if m else ""


def default_target(roots: list[str] | None, url: str) -> str:
    """Vorschlag fürs Zielverzeichnis eines Klons: erste Freigabe (sonst /srv) + Name des Repositorys."""
    root = (roots or [RECOMMENDED_ROOT])[0].rstrip("/") or RECOMMENDED_ROOT
    return f"{root}/{repo_name(url)}"


ROOT_FORBIDDEN = ("/", "/bin", "/boot", "/dev", "/etc", "/lib", "/lib64", "/proc", "/root", "/run", "/sbin", "/sys",
                  "/usr")


def validate_roots(value) -> list[str]:
    """Freigegebene Verzeichnisse für git_roots: absolut, ohne „..“, keine Systemverzeichnisse, höchstens 10.
    Leer = Git-Projekte auf dem Host sperren."""
    items = value if isinstance(value, list) else re.split(r"[\s,]+", str(value or ""))
    roots: list[str] = []
    for r in (str(x).strip() for x in items):
        if not r:
            continue
        r = r.rstrip("/") or "/"
        if r != "/" and (not PATH_RE.match(r) or "/.." in r or "/./" in r):
            raise ValueError(f"Ungültiges Verzeichnis: {r} (absolut, z. B. /srv/app)")
        if r in ROOT_FORBIDDEN or any(r.startswith(f + "/") for f in ("/proc", "/sys", "/dev", "/boot")):
            raise ValueError(f"{r} darf nicht freigegeben werden – ein Verzeichnis mit Anwendungen wählen, "
                             "z. B. /srv oder /opt/apps")
        if r not in roots:
            roots.append(r)
    if len(roots) > 10:
        raise ValueError("Höchstens 10 Verzeichnisse")
    return roots


ROOTS_MIN_AGENT = "0.11.1"           # kennt git_roots_set
VAR_ROOT_MIN_AGENT = "0.11.18"       # erlaubt /var selbst als Freigabe (Unterverzeichnisse wie /var/www schon vorher)
SCRIPT_ROOT_MIN_AGENT = "0.11.2"     # kennt script_root (Startskript als root)
TARGET_MIN_AGENT = "0.11.9"          # kennt target (nur bis zu einem Commit), meldet neue Commits
SCRIPT_JOB_MIN_AGENT = "0.11.10"     # kennt git_script (nur Startskript, kein Pull)
SHA_RE = re.compile(r"^[0-9a-f]{40}$")
TARGET_RE = re.compile(r"^[0-9a-f]{7,40}$")


def ensure_agent(db: Database, host: dict, minimum: str, user: str, settings=None, why: str = "") -> bool:
    """Ist der Agent älter als ``minimum``, zuerst ein signiertes Agent-Update einreihen (ein späterer Job geht dann
    erst an die neue Version, siehe claim_jobs). True, wenn ein Update nötig war."""
    from . import signing
    if signing.version_tuple(host.get("agent_version") or "") >= signing.version_tuple(minimum):
        return False
    state = signing.update_state(host, signing.release_for(settings, host)) if settings else "outdated"
    if state == "reinstall":
        raise ValueError(f"Der Agent ({host.get('agent_version') or '?'}) kann sich nicht selbst aktualisieren – "
                         f"einmal install.sh auf dem Server ausführen{why}")
    if not db.one("SELECT 1 AS x FROM jobs WHERE host_id = ? AND type = 'agent_update' AND status IN "
                  "('pending', 'running')", (host["id"],)):
        db.create_job(host["id"], "agent_update", {}, created_by=user, immediate=True)
    return True


def set_roots(db: Database, host: dict, roots: list[str], user: str, settings=None) -> int:
    """Job git_roots_set (Agent schreibt git_roots in seine agent.conf), danach Inventar aktualisieren. Ist der Agent
    älter als 0.11.1, kennt er den Job nicht – dann zuerst ein signiertes Agent-Update."""
    ensure_agent(db, host, VAR_ROOT_MIN_AGENT if "/var" in roots else ROOTS_MIN_AGENT, user, settings,
                 " oder git_roots von Hand in agent.conf eintragen")
    job_id = db.create_job(host["id"], "git_roots_set", {"roots": roots}, created_by=user, immediate=True)
    db.create_job(host["id"], "refresh", {}, created_by=user, immediate=True)
    db.audit(user, "job.git_roots_set", f"{host['hostname']}: {' '.join(roots) or '(gesperrt)'}")
    return job_id


def validate_params(jtype: str, params: dict) -> dict:
    """Für JOB_TYPES/validate_job: nur bekannte, geprüfte Felder."""
    if jtype == "git_roots_set":
        return {"roots": validate_roots(params.get("roots"))}
    base = clean({"path": params.get("path"), "run_as": params.get("run_as"), "name": "x"}, partial=True)
    out = {"path": base["path"], "run_as": base.get("run_as", "")}
    if jtype in ("git_pull", "git_script"):
        more = clean({k: params.get(k) for k in ("branch", "script", "script_always", "script_timeout",
                                                 "script_root")}, partial=True)
        out.update(branch=more.get("branch", ""), script=more.get("script", ""),
                   script_always=bool(more.get("script_always")), script_timeout=more.get("script_timeout", 600),
                   script_root=bool(more.get("script_root")))
        if jtype == "git_script" and not out["script"]:
            raise ValueError("Kein Startskript eingestellt")
        target = str(params.get("target") or "").strip().lower()
        if target and jtype == "git_pull":
            if not TARGET_RE.match(target):
                raise ValueError("Commit: 7–40 Hex-Zeichen")
            out["target"] = target
    if jtype == "git_keygen":
        out["ssh_remote"] = bool(params.get("ssh_remote"))
    if jtype == "git_clone":
        url = str(params.get("url") or "").strip()
        if not URL_RE.match(url) or (url.startswith("https://") and "@" in url.split("/")[2]):
            raise ValueError("Repository-Adresse: git@github.com:firma/app.git oder https://github.com/firma/app.git "
                             "(ohne Zugangsdaten)")
        branch = str(params.get("branch") or "").strip()
        if branch and (not BRANCH_RE.match(branch) or ".." in branch):
            raise ValueError("Ungültiger Branch")
        out.update(url=url, branch=branch)
    return out


SELF_RE = re.compile(r"system-?checker|syschecker", re.I)


def is_self(p: dict) -> bool:
    """Ist das Projekt syschecker selbst? (Repository, Pfad oder Name) – dann startet „Holen“ den Server neu."""
    return any(SELF_RE.search(str(p.get(k) or "")) for k in ("url", "path", "name", "remote_url"))


def start(db: Database, p: dict, jtype: str, user: str, extra: dict | None = None, force: bool = False) -> int:
    """Job für ein Projekt anlegen (sofort, ohne Wartungsfenster). Bei syschecker selbst wird er eingereiht, solange
    Sicherungen, Wiederherstellungen oder Umzüge laufen – der Neustart danach bräche sie ab: Er steht unter Jobs als
    „geplant“ und geht erst an den Agent, wenn sie fertig sind (``wait_guarded``; ``force`` übergeht das)."""
    wait = False
    if jtype in ("git_pull", "git_script") and is_self(p) and not force:
        from . import tasks
        wait = bool(tasks.running_guarded(db))
    params = validate_params(jtype, job_params(p, jtype, extra))
    # Ältere Agents ignorieren unbekannte Felder (z. B. „target“) und täten dann etwas anderes – deshalb zuerst
    # ein signiertes Update, und der Server gibt den Job nur an einen Agent ab dieser Version heraus (min_agent,
    # siehe Database.claim_jobs): klappt das Update nicht, schlägt der Job mit Hinweis fehl statt falsch zu laufen.
    need = ""
    if jtype in ("git_pull", "git_script") and p.get("script") and p.get("script_root"):
        need = SCRIPT_ROOT_MIN_AGENT                               # ältere Agents kennen „als root“ nicht
    if jtype == "git_pull" and params.get("target"):
        need = TARGET_MIN_AGENT
    if jtype == "git_script":
        need = SCRIPT_JOB_MIN_AGENT
    if need:
        ensure_agent(db, db.get_host(p["host_id"]) or {}, need, user)
        params["min_agent"] = need
    if wait:
        params["wait_guarded"] = True
    job_id = db.create_job(p["host_id"], jtype, params, created_by=user, immediate=True)
    db.execute("UPDATE git_projects SET last_job_id = ? WHERE id = ?", (job_id, p["id"]))
    if wait:
        db.audit(user, "git.queued", f"{p['hostname']}: {p['path']} – wartet auf laufende Sicherungen/Tests")
    if jtype != "git_status":
        db.audit(user, f"job.{jtype}", f"{p['hostname']}: {p['path']}")
    return job_id


def waiting_for(db: Database, job_id: int) -> str:
    """Eingereihter Job (syschecker selbst): worauf er noch wartet – „Wiederherstellungstest: Plan …“, sonst ''."""
    job = db.get_job(job_id) or {}
    if job.get("status") != "pending" or not (job.get("params") or {}).get("wait_guarded"):
        return ""
    from . import tasks
    return tasks.guarded_text(tasks.running_guarded(db))


def behind_count(db: Database, host_id: str | None = None) -> int | dict:
    """Projekte mit neuen Commits auf dem Server: Anzahl für einen Host, ohne host_id {host_id: Anzahl}."""
    rows = db.query("SELECT host_id, status_json FROM git_projects" + (" WHERE host_id = ?" if host_id else ""),
                    (host_id,) if host_id else ())
    counts: dict = {}
    for r in rows:
        try:
            if (json.loads(r["status_json"] or "{}") or {}).get("behind"):
                counts[r["host_id"]] = counts.get(r["host_id"], 0) + 1
        except ValueError:
            continue
    return counts.get(host_id, 0) if host_id else counts


BULK_ACTIONS = {"pull": "Aktualisieren + Startskript", "run-script": "Startskript ausführen", "check": "Abgleichen"}


def bulk_start(db: Database, pids: list[int], action: str, user: str, allowed=None) -> tuple[int, list[str]]:
    """Mehrere Projekte auf einmal: pull (git pull + Startskript wie eingestellt), run-script (nur Startskript,
    holt nichts) oder check. -> (gestartet, übersprungen mit Grund). allowed(host_id): darf der Benutzer steuern?"""
    if action not in BULK_ACTIONS:
        raise ValueError("Aktion: " + ", ".join(BULK_ACTIONS))
    started, skipped = 0, []
    for pid in dict.fromkeys(pids):
        p = get(db, int(pid))
        if not p:
            continue
        if allowed and not allowed(p["host_id"]):
            skipped.append(f"{p['hostname']}: {p['name']} (keine Berechtigung)")
        elif busy(db, p) if action == "check" else make_room(db, p, user):   # wartender Abgleich weicht pull/Skript
            skipped.append(f"{p['hostname']}: {p['name']} (läuft schon ein Git-Job)")
        elif action == "run-script" and not p.get("script"):
            skipped.append(f"{p['hostname']}: {p['name']} (kein Startskript)")
        else:
            try:
                if action == "check":
                    start(db, p, "git_status", user)
                else:
                    start(db, p, "git_script" if action == "run-script" else "git_pull", user)
                started += 1
            except ValueError as e:
                skipped.append(f"{p['hostname']}: {p['name']} ({e})")
    return started, skipped


def active_job(db: Database, p: dict) -> dict | None:
    """Der Git-Job, der für dieses Projekt gerade wartet oder läuft (der älteste), sonst None."""
    return db.one("SELECT id, host_id, type, status, created_at, started_at, immediate, params_json FROM jobs "
                  "WHERE host_id = ? AND type LIKE 'git_%' AND status IN ('pending', 'running') AND params_json LIKE ? "
                  "ORDER BY id LIMIT 1", (p["host_id"], f'%"{p["path"]}"%'))


def busy(db: Database, p: dict) -> bool:
    return active_job(db, p) is not None


def already_checking(db: Database, p: dict) -> tuple[dict | None, str]:
    """„Abgleichen“, während schon ein Abgleich läuft oder wartet: kein Fehler – derselbe Job liefert das Ergebnis."""
    from .api import _human
    job = active_job(db, p)
    if not job or job["type"] != "git_status":
        return None, ""
    if job["status"] == "running":
        age = _human(max(0, now() - (job["started_at"] or job["created_at"])))
        return job, (f"Abgleich für {p['name']} läuft schon (#{job['id']}, seit {age}) – das Ergebnis erscheint, "
                     f"sobald der Server fertig ist")
    return job, (f"Abgleich für {p['name']} wartet schon (#{job['id']}) – er startet, sobald der Server den Auftrag "
                 f"abholt")


def make_room(db: Database, p: dict, user: str) -> str:
    """Vor einer Aktion von Hand (Abgleichen, Aktualisieren, Klonen …): Ein nur wartender Abgleich (git fetch) wird
    durch die Aktion ersetzt – sie holt den Stand ohnehin. Liefert, was sonst noch blockiert ('' = frei), mit Nummer,
    Zustand und Grund, damit der Job unter Jobs zu finden (und abzubrechen) ist."""
    for _ in range(20):
        job = active_job(db, p)
        if not job:
            return ""
        if job["type"] == "git_status" and job["status"] == "pending":
            db.cancel_job(job["id"], by=user)
            continue
        return blocked_text(db, job)
    return "Für dieses Projekt warten zu viele Git-Jobs"


def blocked_text(db: Database, job: dict) -> str:
    """„Für dieses Projekt läuft schon ein Git-Job: #12 Git-Projekt aktualisieren, seit 3 min …“"""
    from .api import _human
    from .db import JOB_TYPES
    label = JOB_TYPES.get(job["type"], job["type"])
    if job["status"] == "running":
        age = _human(max(0, now() - (job["started_at"] or job["created_at"])))
        return (f"Für dieses Projekt läuft schon ein Git-Job: #{job['id']} {label}, seit {age}. Unter Jobs lässt er "
                "sich abbrechen, falls er hängt.")
    from .scheduling import annotate_jobs
    j = dict(job, params=json.loads(job.get("params_json") or "{}"))
    annotate_jobs(db, [j])
    host = db.get_host(job["host_id"]) or {}
    why = j.get("held_until") or ""
    if not why and now() - (host.get("last_seen") or 0) > 300:
        why = f"darauf, dass {host.get('hostname') or job['host_id']} sich meldet"
    age = _human(max(0, now() - job["created_at"]))
    if why:
        return (f"Für dieses Projekt wartet schon ein Git-Job: #{job['id']} {label}, seit {age}; wartet {why}. "
                "Unter Jobs lässt er sich abbrechen, falls er nicht mehr gebraucht wird.")
    return (f"Für dieses Projekt wartet schon ein Git-Job: #{job['id']} {label}, seit {age}. Unter Jobs lässt er "
            "sich abbrechen, falls er nicht mehr gebraucht wird.")


def parse_status(output: str) -> dict | None:
    for line in reversed((output or "").splitlines()):
        if line.startswith(MARK):
            try:
                data = json.loads(line[len(MARK):])
            except ValueError:
                return None
            return data if isinstance(data, dict) else None
    return None


def _clean_status(st: dict) -> dict:
    def head(h):
        if not isinstance(h, dict):
            return None
        return {"sha": str(h.get("sha") or "")[:40], "subject": str(h.get("subject") or "")[:200],
                "time": int(h.get("time") or 0) if str(h.get("time") or "0").isdigit() else 0,
                "author": str(h.get("author") or "")[:100]}
    num = lambda v: int(v) if isinstance(v, int) and 0 <= v < 10 ** 7 else 0  # noqa: E731
    return {"branch": str(st.get("branch") or "")[:200], "upstream": str(st.get("upstream") or "")[:200],
            "ahead": num(st.get("ahead")), "behind": num(st.get("behind")), "dirty": num(st.get("dirty")),
            "remote": re.sub(r"(https?://)[^/@]+@", r"\1", str(st.get("remote") or ""))[:300],
            "head": head(st.get("head")), "remote_head": head(st.get("remote_head")),
            "fetch_error": str(st.get("fetch_error") or "")[:500], "deploy_key": str(st.get("deploy_key") or "")[:600],
            "run_as": str(st.get("run_as") or "")[:40], "pulled": bool(st.get("pulled")),
            "script_rc": st.get("script_rc") if isinstance(st.get("script_rc"), int) else None,
            "incoming": _clean_incoming(st.get("incoming")) if "incoming" in st else None}


def _clean_incoming(items) -> list[dict]:
    """Neue Commits auf dem Server (vom Agent ab 0.11.9), neueste zuerst."""
    out = []
    for c in items if isinstance(items, list) else []:
        if not isinstance(c, dict) or not SHA_RE.match(str(c.get("sha") or "")):
            continue
        files = [{"status": str(f.get("status") or "")[:1], "path": str(f.get("path") or "")[:300]}
                 for f in (c.get("files") if isinstance(c.get("files"), list) else []) if isinstance(f, dict)][:30]
        total = c.get("files_total")
        out.append({"sha": str(c["sha"]), "subject": str(c.get("subject") or "")[:200],
                    "author": str(c.get("author") or "")[:100],
                    "time": int(c.get("time") or 0) if str(c.get("time") or "0").isdigit() else 0,
                    "files": files, "files_total": total if isinstance(total, int) and 0 <= total < 10 ** 6
                    else len(files)})
        if len(out) >= 50:
            break
    return out


def on_result(db: Database, notifier, host: dict, job: dict, status: str, output: str) -> bool:
    """Ergebnis eines git_*-Jobs übernehmen. Liefert True, wenn das Projekt bekannt ist (dann meldet es
    Fehler selbst – kein allgemeines „Job fehlgeschlagen“)."""
    params = job.get("params") or {}
    p = db.one("SELECT g.*, h.hostname FROM git_projects g JOIN hosts h ON h.id = g.host_id "
               "WHERE g.host_id = ? AND g.path = ?", (host["id"], params.get("path")))
    if not p:
        return False
    p = _decorate(p)
    raw = parse_status(output)
    st = _clean_status(raw) if raw else None
    if st:
        if not st["deploy_key"]:
            st["deploy_key"] = p["status"].get("deploy_key", "")
        db.execute("UPDATE git_projects SET status_json = ?, checked_at = ? WHERE id = ?",
                   (json.dumps(st), now(), p["id"]))
    title = f"{host['hostname']}: Git-Projekt {p['name']}"
    if job["type"] == "git_pull":
        db.execute("UPDATE git_projects SET last_pull_at = ?, last_pull_ok = ? WHERE id = ?",
                   (now(), 1 if status == "success" else 0, p["id"]))
        if status == "success" and st and st["pulled"] and notifier:
            sub = (st.get("head") or {}).get("subject", "")
            notifier.emit("git_pulled", f"{title} aktualisiert", f"Neuer Stand: {sub}"
                          + (" – Startskript ausgeführt" if st.get("script_rc") == 0 else ""), host)
    automatic = job["type"] == "git_status" and job.get("created_by") == "automatisch"
    if automatic and status != "success":
        tries = int(p.get("retry_count") or 0) + 1
        if tries < RETRY_ATTEMPTS:
            # Netz/DNS/Firewall wackelt oft nur kurz: kein Fehler, kein Hinweis – in Kürze noch einmal versuchen
            db.execute("UPDATE jobs SET status = 'retry' WHERE id = ?", (job["id"],))
            db.execute("UPDATE git_projects SET retry_count = ?, retry_at = ? WHERE id = ?",
                       (tries, now() + RETRY_DELAYS[tries - 1], p["id"]))
            return True
        db.execute("UPDATE git_projects SET retry_count = 0, retry_at = 0 WHERE id = ?", (p["id"],))
    elif job["type"] == "git_status" and status == "success":
        db.execute("UPDATE git_projects SET retry_count = 0, retry_at = 0 WHERE id = ?", (p["id"],))
    if status != "success" and notifier:
        tail = "\n    ".join((output or "").strip().splitlines()[-6:-1] or ["(keine Ausgabe)"])
        label = _job_label(job["type"]) + (f" ({RETRY_ATTEMPTS} Versuche)" if automatic else "")
        why = explain_error(output or "")
        notifier.emit("git_failed", f"{title}: {label} fehlgeschlagen", (why + "\n\n" if why else "") + tail, host)
    if job["type"] == "git_status" and st and status == "success":
        _after_check(db, notifier, host, get(db, p["id"]))
    if job["type"] == "git_clone" and status == "success" and p["script"] and p["script_clone"]:
        start(db, get(db, p["id"]), "git_script", job.get("created_by") or "syschecker")     # erster Start
    if p.get("set_id"):
        from . import gitsets
        gitsets.advance(db, p["set_id"], notifier)      # „eine nach der anderen“: gleich weiter zur nächsten Maschine
    return True


_SSH_PORT = re.compile(r"ssh: connect to host (\S+) port (\d+): (Connection timed out|Connection refused|No route to host|"
                       r"Network is unreachable)")


def explain_error(output: str) -> str:
    """Häufige Git-/SSH-Fehler in einem Satz erklären – steht in der Meldung und auf der Job-Seite vor der Ausgabe."""
    out = output or ""
    m = _SSH_PORT.search(out)
    if m:
        host, port = m.group(1), m.group(2)
        if host == "github.com" and port == "22":
            return ("Der Host erreicht github.com über SSH (Port 22) nicht – meist sperrt eine Firewall ausgehende "
                    "Verbindungen auf Port 22. Abhilfe: Port 22 zu GitHub freigeben; GitHub nutzt viele Adressen, am "
                    "einfachsten das ganze Netz von GitHub (AS36459).")
        return (f"Der Host erreicht {host} über SSH (Port {port}) nicht – meist sperrt eine Firewall ausgehende "
                f"Verbindungen auf Port {port}, oder das Netz war gestört.")
    if "Could not resolve hostname" in out or "Could not resolve host" in out:
        return "Der Name des Git-Servers lässt sich nicht auflösen – DNS des Hosts prüfen."
    if "Permission denied (publickey)" in out:
        return ("Der Git-Server lehnt den Schlüssel ab – den Deploy-Key des Projekts beim Repository hinterlegen "
                "(Lesezugriff genügt).")
    if "Host key verification failed" in out:
        return ("Der Host-Schlüssel des Git-Servers ist unbekannt oder hat sich geändert – erst prüfen, dann in "
                "known_hosts eintragen.")
    if re.search(r"Repository not found|does not appear to be a git repository", out):
        return "Das Repository gibt es unter dieser Adresse nicht, oder der Deploy-Key hat keinen Zugriff darauf."
    if "Cannot fast-forward to multiple branches" in out or "but no such ref was fetched" in out:
        return ("Im selben Verzeichnis hat zur gleichen Zeit ein anderer Vorgang geholt, z. B. der Updater von syschecker. "
                "Am Projekt ist nichts kaputt: einfach noch einmal aktualisieren. Ab Linux-Agent 0.11.36 kommt das nicht "
                "mehr vor.")
    return ""


def _job_label(jtype: str) -> str:
    return {"git_status": "Abgleich", "git_pull": "Aktualisieren", "git_script": "Startskript", "git_keygen": "Deploy-Key",
            "git_clone": "Klonen"}.get(jtype, jtype)


def _after_check(db: Database, notifier, host: dict, p: dict) -> None:
    st = p["status"]
    remote = (st.get("remote_head") or {}).get("sha", "")
    if not st.get("behind") or not remote or p["action"] == "off":
        return
    if p.get("set_id"):
        from . import gitsets
        if gitsets.after_check(db, notifier, host, p, remote):
            return                     # gemeinsames Projekt: eine Meldung für alle bzw. eine Maschine nach der anderen
    if p["action"] == "pull" and p.get("guard_block_sha") and p["guard_block_sha"] == remote:
        # dieser Stand wurde nach fehlgeschlagener Funktionsprüfung zurückgespielt – nicht erneut automatisch ziehen
        if p["notified_sha"] != remote and notifier:
            notifier.emit("git_update", f"{host['hostname']}: {p['name']} wird nicht automatisch aktualisiert",
                          "Dieser Stand wurde nach fehlgeschlagener Funktionsprüfung zurückgespielt. Erst ein neuerer "
                          "Stand wird wieder automatisch gezogen – oder „Aktualisieren“ von Hand.", host)
            db.execute("UPDATE git_projects SET notified_sha = ? WHERE id = ?", (remote, p["id"]))
    elif p["action"] == "pull" and not st.get("dirty") and not busy(db, p):
        try:
            start(db, p, "git_pull", "automatisch")
        except ValueError:
            pass                       # syschecker selbst, gerade läuft eine Sicherung: beim nächsten Abgleich
    elif p["action"] == "notify" and p["notified_sha"] != remote and notifier:
        notifier.emit("git_update", f"{host['hostname']}: neuer Stand für {p['name']}",
                      f"{pl_count(st['behind'], 'Commit|Commits')} auf {st.get('upstream') or 'dem Server'}: "
                      f"{(st.get('remote_head') or {}).get('subject', '')}", host)
        db.execute("UPDATE git_projects SET notified_sha = ? WHERE id = ?", (remote, p["id"]))


def scheduled_task(db: Database):
    """Regelmäßiger Abgleich (git fetch) je Projekt nach seinem Intervall."""
    last = {"run": 0.0}

    def tick(now_ts: float) -> None:
        if now_ts - last["run"] < 60:
            return
        last["run"] = now_ts
        for p in db.query("SELECT g.*, h.hostname, j.created_at AS last_job_at FROM git_projects g "
                          "JOIN hosts h ON h.id = g.host_id LEFT JOIN jobs j ON j.id = g.last_job_id "
                          "WHERE g.interval_min > 0"):
            p = _decorate(p)
            due = next_check(p)
            if due is None or now_ts < due:
                continue
            if not busy(db, p):                   # offline: der Job wartet, kein zweiter wird angelegt
                start(db, p, "git_status", "automatisch")
    return tick


# --------------------------------------------------------------------------
# Gefundene Repositories (Inventar des Agents)
# --------------------------------------------------------------------------

def store_inventory(db: Database, host_id: str, data) -> None:
    if not isinstance(data, dict):
        db.execute("DELETE FROM git_found WHERE host_id = ?", (host_id,))
        return
    repos = []
    for r in data.get("repos") if isinstance(data.get("repos"), list) else []:
        if isinstance(r, dict) and isinstance(r.get("path"), str) and PATH_RE.match(r["path"]):
            repos.append({"path": r["path"][:300], "run_as": str(r.get("run_as") or "")[:40],
                          "branch": str(r.get("branch") or "")[:200], "upstream": str(r.get("upstream") or "")[:200],
                          "remote": re.sub(r"(https?://)[^/@]+@", r"\1", str(r.get("remote") or ""))[:300],
                          "head": str(r.get("head") or "")[:40],
                          "dirty": r.get("dirty") if isinstance(r.get("dirty"), int) else 0})
    roots = [str(x)[:300] for x in (data.get("roots") if isinstance(data.get("roots"), list) else [])][:20]
    db.execute("INSERT INTO git_found(host_id, data_json, updated_at) VALUES(?, ?, ?) ON CONFLICT(host_id) DO UPDATE "
               "SET data_json = excluded.data_json, updated_at = excluded.updated_at",
               (host_id, json.dumps({"roots": roots, "repos": repos[:100]}), now()))


def found(db: Database, host_id: str) -> dict:
    """{"enabled": git_roots gesetzt, "roots", "repos" (mit bound=True, wenn schon gebunden),
    "recommended_root": empfohlene Freigabe (/srv)}"""
    row = db.one("SELECT data_json, updated_at FROM git_found WHERE host_id = ?", (host_id,))
    if not row:
        return {"enabled": False, "roots": [], "repos": [], "updated_at": None, "recommended_root": RECOMMENDED_ROOT}
    data = json.loads(row["data_json"])
    bound = {r["path"] for r in db.query("SELECT path FROM git_projects WHERE host_id = ?", (host_id,))}
    for r in data["repos"]:
        r["bound"] = r["path"] in bound
    return {"enabled": True, **data, "updated_at": row["updated_at"], "recommended_root": RECOMMENDED_ROOT}


STATE_LABELS = {"current": ("aktuell", "ok"), "behind": ("neuer Stand verfügbar", "warn"),
                "ahead": ("lokal voraus", "warn"), "dirty": ("lokale Änderungen", "warn"),
                "detached": ("fester Stand, kein Branch", ""), "error": ("Abgleich fehlgeschlagen", "crit"), "unknown": ("noch nicht geprüft", "")}


def last_job(db: Database, p: dict) -> dict | None:
    if not p.get("last_job_id"):
        return None
    return db.one("SELECT id, type, status, created_at, finished_at FROM jobs WHERE id = ?", (p["last_job_id"],))


def overview(db: Database, flt: str = "") -> dict:
    items = list_projects(db)
    all_items = items
    if flt:
        items = [p for p in items if p["state"] == flt]
    return {"projects": items, "flt": flt, "counts": {s: sum(1 for p in all_items if p["state"] == s)
                                          for s in ("current", "behind", "ahead", "dirty", "detached", "error", "unknown",
                                                    "uncloned")},
            "checked": int(time.time())}
